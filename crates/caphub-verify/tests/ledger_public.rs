//! The ledger public store and the watcher's inclusion check (l.1073):
//! box records (tag, leaf, epoch, idx) proven against signed epoch roots read from the store, with
//! a fresh THROWAWAY ML-DSA-65 root key per test.

use std::path::{Path, PathBuf};
use std::time::Duration;

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use caphub_verify::ledger::core::*;
use caphub_verify::ledger::public::{Checker, Claim, Fail, Store};
use pb_formats::canonical::canonical_bytes;
use pb_formats::common::{B64u, Hash32};
use pb_formats::ledger::{EpochRoot, EpochRootStatement, LedgerRootKeyPin, ROOT_SIGNING_PREFIX};
use sha2::Digest;

const P: Profile = Profile::V49;
const LOG: &str = "pb-ledger-dev-2";

struct Built {
    claims: Vec<Claim>,
    file: Vec<u8>,
    root: H,
    leaf_count: u32,
}

/// Epoch `n` with three box records plus padding, as an honest ledger builds it.
fn build_epoch(n: u64) -> Built {
    let tag_key = [7u8; 32];
    let mut claims: Vec<Claim> = (1..=3u64)
        .map(|seq| {
            let t = tag(&tag_key, seq + 100 * n);
            Claim {
                subject: format!("stream s seq {}", seq + 10 * n),
                epoch: n,
                idx: 0,
                tag: t,
                leaf: leaf(&P, &t, &[seq as u8; 32]),
            }
        })
        .collect();
    let leaf_count = 256u32;
    let k = pad_key(b"padding secret", n);
    let mut pairs: Vec<(H, H)> = claims.iter().map(|c| (c.tag, c.leaf)).collect();
    for i in 0..(leaf_count - 3) {
        pairs.push(pad_pair(&P, &k, i));
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    for c in &mut claims {
        c.idx = pairs.iter().position(|p| p.0 == c.tag).unwrap() as u64;
    }
    let mut file = b"LSET".to_vec();
    file.push(1);
    file.extend(n.to_be_bytes());
    file.extend(leaf_count.to_be_bytes());
    file.extend(300u32.to_be_bytes());
    file.push(1);
    file.extend(256u32.to_be_bytes());
    for (t, l) in &pairs {
        file.extend(t);
        file.extend(l);
    }
    let root = merkle_root(&pairs.iter().map(|p| p.1).collect::<Vec<_>>()).unwrap();
    Built {
        claims,
        file,
        root,
        leaf_count,
    }
}

struct RootKey {
    kp: PqdsaKeyPair,
}

impl RootKey {
    fn new() -> Self {
        RootKey {
            kp: PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap(),
        }
    }
    fn pk(&self) -> Vec<u8> {
        self.kp.public_key().as_ref().to_vec()
    }
    fn pin(&self) -> LedgerRootKeyPin {
        LedgerRootKeyPin {
            v: 1,
            log_id: LOG.into(),
            keys: vec![pb_formats::ledger::LedgerRootKey {
                from_epoch: 1,
                root_key_id: Hash32::of(&self.pk()),
                public_key: B64u::encode(&self.pk()),
                kms_key_arn: "arn:aws:kms:eu-central-1:0:key/x".into(),
            }],
        }
    }
    fn sign(&self, s: EpochRootStatement) -> EpochRoot {
        let msg = [ROOT_SIGNING_PREFIX, &canonical_bytes(&s).unwrap()].concat();
        let mut sig = vec![0u8; 3309];
        let len = self.kp.sign(&msg, &mut sig).unwrap();
        sig.truncate(len);
        EpochRoot {
            statement: s,
            sig: B64u::encode(&sig),
        }
    }
}

fn statement(key: &RootKey, n: u64, b: &Built, prev_anchor: &H) -> EpochRootStatement {
    EpochRootStatement {
        v: 1,
        log_id: LOG.into(),
        epoch: n,
        epoch_root: Hash32(hex::encode(b.root)),
        anchor_hash: Hash32(hex::encode(anchor_hash(
            prev_anchor,
            &b.root,
            n,
            b.leaf_count,
        ))),
        leaf_count: b.leaf_count,
        leaf_set_hash: Hash32(hex::encode(sha2::Sha256::digest(&b.file))),
        closed_at: 1_796_600_000_000,
        root_key_id: Hash32::of(&key.pk()),
    }
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("caphub-public-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("epochs")).unwrap();
    std::fs::create_dir_all(d.join("leafsets")).unwrap();
    d
}

/// A store with epochs 1..=n signed by `key`; returns every epoch's claims.
fn store(d: &Path, key: &RootKey, n: u64) -> Vec<Vec<Claim>> {
    let mut prev = [0u8; 32];
    let mut out = Vec::new();
    for e in 1..=n {
        let b = build_epoch(e);
        let s = statement(key, e, &b, &prev);
        prev = anchor_hash(&prev, &b.root, e, b.leaf_count);
        write_root(d, e, &key.sign(s));
        std::fs::write(
            d.join("leafsets")
                .join(hex::encode(sha2::Sha256::digest(&b.file))),
            &b.file,
        )
        .unwrap();
        out.push(b.claims);
    }
    out
}

fn write_root(d: &Path, n: u64, r: &EpochRoot) {
    std::fs::write(
        d.join(format!("epochs/{n}.root.json")),
        canonical_bytes(r).unwrap(),
    )
    .unwrap();
}

fn open(d: &Path) -> Store {
    Store::open(d.to_str().unwrap(), Duration::from_secs(5)).unwrap()
}

fn bad(r: Result<(), Fail>) -> String {
    match r {
        Err(Fail::Bad(e)) => e,
        other => panic!("want Bad, got {other:?}"),
    }
}

#[test]
fn formats_71_31_box_records_are_proven_against_signed_epoch_roots() {
    let d = tmp("good");
    let key = RootKey::new();
    let claims = store(&d, &key, 3);
    let st = open(&d);
    let pin = key.pin();
    let mut ck = Checker::new(&st, &pin).unwrap();
    for c in claims.iter().flatten() {
        ck.check(c).unwrap();
    }
    ck.load_through(3);
    assert_eq!(ck.anchor_chain(), Some(Ok(())));
}

#[test]
fn formats_71_31_wrong_pin_and_forged_root_are_refuted() {
    let d = tmp("forged");
    let key = RootKey::new();
    let claims = store(&d, &key, 2);
    let st = open(&d);
    // Wrong pin: another (throwaway) key, e.g. the old log's.
    let other = RootKey::new();
    let pin = other.pin();
    let mut ck = Checker::new(&st, &pin).unwrap();
    let e = bad(ck.check(&claims[0][0]));
    assert!(e.contains("epochs/1.root.json"), "{e}");
    // Forged root: epoch 2's statement re-signed by another key, under the real pin.
    let b = build_epoch(2);
    let forged = other.sign(statement(&key, 2, &b, &[9u8; 32]));
    write_root(&d, 2, &forged);
    let pin = key.pin();
    let mut ck = Checker::new(&st, &pin).unwrap();
    ck.check(&claims[0][0]).unwrap();
    let e = bad(ck.check(&claims[1][0]));
    assert!(e.contains("signature"), "{e}");
    // A pin for another log.
    let mut foreign = key.pin();
    foreign.log_id = "pb-ledger-prod".into();
    let mut ck = Checker::new(&st, &foreign).unwrap();
    let e = bad(ck.check(&claims[0][0]));
    assert!(e.contains("log"), "{e}");
}

#[test]
fn formats_71_31_root_of_another_epoch_and_edited_leaf_set_are_refuted() {
    let d = tmp("swap");
    let key = RootKey::new();
    let claims = store(&d, &key, 2);
    // epochs/2.root.json holding epoch 1's (validly signed) root.
    std::fs::copy(d.join("epochs/1.root.json"), d.join("epochs/2.root.json")).unwrap();
    let st = open(&d);
    let pin = key.pin();
    let mut ck = Checker::new(&st, &pin).unwrap();
    let e = bad(ck.check(&claims[1][0]));
    assert!(e.contains("epoch 1"), "{e}");
    // An edited leaf set under the signed name: its hash no longer matches.
    let d = tmp("edit");
    let claims = store(&d, &key, 1);
    let b = build_epoch(1);
    let name = d
        .join("leafsets")
        .join(hex::encode(sha2::Sha256::digest(&b.file)));
    let mut f = std::fs::read(&name).unwrap();
    let last = f.len() - 1;
    f[last] ^= 1;
    std::fs::write(&name, f).unwrap();
    let st = open(&d);
    let mut ck = Checker::new(&st, &pin).unwrap();
    let e = bad(ck.check(&claims[0][0]));
    assert!(e.contains("leaf-set file hash"), "{e}");
}

#[test]
fn formats_71_31_a_served_pair_not_in_the_signed_set_is_refuted() {
    let d = tmp("pair");
    let key = RootKey::new();
    let claims = store(&d, &key, 1);
    let st = open(&d);
    let pin = key.pin();
    let mut ck = Checker::new(&st, &pin).unwrap();
    // Edited leaf.
    let mut c = claims[0][0].clone();
    c.leaf[0] ^= 1;
    assert!(bad(ck.check(&c)).contains("different pair"));
    // idx pointing at another record.
    let mut c = claims[0][0].clone();
    c.idx = claims[0][1].idx;
    assert!(bad(ck.check(&c)).contains("different pair"));
    // idx outside the set.
    let mut c = claims[0][0].clone();
    c.idx = 256;
    assert!(bad(ck.check(&c)).contains("outside"));
    // Claimed in another epoch than the one holding it.
    let mut c = claims[0][0].clone();
    c.epoch = 2;
    assert!(
        matches!(ck.check(&c), Err(Fail::Missing(_))),
        "epoch 2 not published"
    );
}

#[test]
fn formats_71_31_unpublished_root_or_leaf_set_is_missing_never_a_pass() {
    let d = tmp("missing");
    let key = RootKey::new();
    let claims = store(&d, &key, 3);
    std::fs::remove_file(d.join("epochs/1.root.json")).unwrap();
    let b = build_epoch(3);
    std::fs::remove_file(
        d.join("leafsets")
            .join(hex::encode(sha2::Sha256::digest(&b.file))),
    )
    .unwrap();
    let st = open(&d);
    let pin = key.pin();
    let mut ck = Checker::new(&st, &pin).unwrap();
    assert!(
        matches!(ck.check(&claims[0][0]), Err(Fail::Missing(e)) if e.contains("not published"))
    );
    ck.check(&claims[1][0]).unwrap();
    assert!(matches!(ck.check(&claims[2][0]), Err(Fail::Missing(e)) if e.contains("leafsets/")));
    ck.load_through(3);
    assert_eq!(
        ck.anchor_chain(),
        None,
        "a chain with a hole is not checked, never passed"
    );
}

#[test]
fn formats_71_31_store_paths_are_strict() {
    let key = RootKey::new();
    let pin = key.pin();
    for s in ["http://ledger/x", "s3://bucket", "file:///x"] {
        assert!(Store::open(s, Duration::from_secs(1)).is_err(), "{s}");
    }
    assert!(Store::open("/nonexistent/caphub-store", Duration::from_secs(1)).is_err());
    // A symlinked root file is not read.
    let d = tmp("link");
    let claims = store(&d, &key, 1);
    let real = d.join("real.root.json");
    std::fs::rename(d.join("epochs/1.root.json"), &real).unwrap();
    std::os::unix::fs::symlink(&real, d.join("epochs/1.root.json")).unwrap();
    let st = open(&d);
    let mut ck = Checker::new(&st, &pin).unwrap();
    assert!(ck.check(&claims[0][0]).is_err());
    // A pin that fails its own checks is refused up front.
    let mut empty = pin.clone();
    empty.keys.clear();
    assert!(Checker::new(&st, &empty).is_err());
}
