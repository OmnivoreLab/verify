//! Epoch roots, leaf sets, inclusion and the anchor-hash chain (FORMATS §49.4–49.7, P7), built with
//! the §49 profile and a fresh ML-DSA-65 ledger root key.

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use caphub_verify::ledger::core::*;
use caphub_verify::ledger::epoch::*;
use caphub_verify::ledger::stream::VerifiedRecord;
use pb_formats::canonical::canonical_bytes;
use pb_formats::common::{B64u, Hash32};
use pb_formats::ledger::{EpochRoot, EpochRootStatement, LedgerRootKeyPin, ROOT_SIGNING_PREFIX};
use sha2::Digest;

const P: Profile = Profile::V49;

struct Built {
    records: Vec<VerifiedRecord>,
    file: Vec<u8>,
    root: H,
    leaf_count: u32,
}

/// Epoch `n` holding three records of one stream plus padding, as an honest ledger builds it.
fn build_epoch(n: u64) -> Built {
    let tag_key = [7u8; 32];
    let mut recs: Vec<VerifiedRecord> = (1..=3u64)
        .map(|seq| {
            let t = tag(&tag_key, seq + 100 * n);
            let l = leaf(&P, &t, &[seq as u8; 32]);
            VerifiedRecord {
                seq,
                tag: t,
                leaf: l,
                epoch: Some(n),
                index: 0,
                proof: None,
            }
        })
        .collect();
    let leaf_count = 256u32;
    let k = pad_key(b"padding secret", n);
    let mut pairs: Vec<(H, H)> = recs.iter().map(|r| (r.tag, r.leaf)).collect();
    for i in 0..(leaf_count - 3) {
        pairs.push(pad_pair(&P, &k, i));
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    for r in &mut recs {
        r.index = pairs.iter().position(|p| p.0 == r.tag).unwrap() as u64;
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
        records: recs,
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
    fn pin(&self, log: &str) -> LedgerRootKeyPin {
        LedgerRootKeyPin {
            v: 1,
            log_id: log.into(),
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
        log_id: "pb-ledger-dev".into(),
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

#[test]
fn spec_formats_49_signed_root_leaf_set_and_inclusion_verify() {
    let key = RootKey::new();
    let b = build_epoch(1);
    let root = key.sign(statement(&key, 1, &b, &[0; 32]));
    let f = verify_epoch_root(&root, &key.pin("pb-ledger-dev")).unwrap();
    let ls = check_leaf_set(&f, &b.file).unwrap();
    for r in &b.records {
        check_inclusion(r, &f, &ls).unwrap();
        // With a served proof too.
        let leaves: Vec<H> = ls.pairs.iter().map(|p| p.1).collect();
        let proof = proof_for(&leaves, r.index as usize);
        let with = VerifiedRecord {
            proof: Some(proof),
            ..r.clone()
        };
        check_inclusion(&with, &f, &ls).unwrap();
    }
}

/// Siblings leaf→root for index i.
fn proof_for(leaves: &[H], mut i: usize) -> Vec<H> {
    let mut level = leaves.to_vec();
    let mut out = Vec::new();
    while level.len() > 1 {
        out.push(level[i ^ 1]);
        level = level.chunks(2).map(|c| node(&c[0], &c[1])).collect();
        i /= 2;
    }
    out
}

#[test]
fn spec_formats_49_root_signature_refusals() {
    let key = RootKey::new();
    let b = build_epoch(1);
    let s = statement(&key, 1, &b, &[0; 32]);
    let root = key.sign(s.clone());
    // Another key's pin.
    let other = RootKey::new();
    assert!(matches!(
        verify_epoch_root(&root, &other.pin("pb-ledger-dev")),
        Err(RootError::KeyId(_))
    ));
    // Another log's pin (`dev` root against the prod pin).
    assert!(matches!(
        verify_epoch_root(&root, &key.pin("pb-ledger-prod")),
        Err(RootError::LogId { .. })
    ));
    // Signed by another key but claiming the pinned key id.
    let forged = other.sign(s.clone());
    assert_eq!(
        verify_epoch_root(&forged, &key.pin("pb-ledger-dev")),
        Err(RootError::Signature)
    );
    // Tampered statement.
    let mut t = root.clone();
    t.statement.leaf_count = 512;
    assert_eq!(
        verify_epoch_root(&t, &key.pin("pb-ledger-dev")),
        Err(RootError::Signature)
    );
    // A pin whose key does not hash to its id.
    let mut bad_pin = key.pin("pb-ledger-dev");
    bad_pin.keys[0].public_key = B64u::encode(&other.pk());
    assert_eq!(verify_epoch_root(&root, &bad_pin), Err(RootError::PinKey));
    // A signature without the domain prefix does not verify.
    let mut sig = vec![0u8; 3309];
    let len = key
        .kp
        .sign(&canonical_bytes(&s).unwrap(), &mut sig)
        .unwrap();
    sig.truncate(len);
    let bare = EpochRoot {
        statement: s,
        sig: B64u::encode(&sig),
    };
    assert_eq!(
        verify_epoch_root(&bare, &key.pin("pb-ledger-dev")),
        Err(RootError::Signature)
    );
}

#[test]
fn spec_formats_49_leaf_set_and_inclusion_refusals() {
    let key = RootKey::new();
    let b = build_epoch(1);
    let f = verify_epoch_root(
        &key.sign(statement(&key, 1, &b, &[0; 32])),
        &key.pin("pb-ledger-dev"),
    )
    .unwrap();
    // A different leaf-set file than the root names.
    let other = build_epoch(2);
    assert_eq!(
        check_leaf_set(&f, &other.file),
        Err(InclusionError::LeafSetHash(1))
    );
    let ls = check_leaf_set(&f, &b.file).unwrap();
    let r = b.records[0].clone();
    assert_eq!(
        check_inclusion(
            &VerifiedRecord {
                epoch: Some(2),
                ..r.clone()
            },
            &f,
            &ls
        ),
        Err(InclusionError::NotInEpoch(r.seq, 1))
    );
    assert_eq!(
        check_inclusion(
            &VerifiedRecord {
                epoch: None,
                ..r.clone()
            },
            &f,
            &ls
        ),
        Err(InclusionError::NotInEpoch(r.seq, 1))
    );
    assert_eq!(
        check_inclusion(
            &VerifiedRecord {
                index: 256,
                ..r.clone()
            },
            &f,
            &ls
        ),
        Err(InclusionError::Index(r.seq))
    );
    let wrong_index = (r.index + 1) % 256;
    assert_eq!(
        check_inclusion(
            &VerifiedRecord {
                index: wrong_index,
                ..r.clone()
            },
            &f,
            &ls
        ),
        Err(InclusionError::Pair(r.seq))
    );
    let bad_proof = VerifiedRecord {
        proof: Some(vec![[0; 32]; 8]),
        ..r.clone()
    };
    assert_eq!(
        check_inclusion(&bad_proof, &f, &ls),
        Err(InclusionError::Proof(r.seq))
    );
}

#[test]
fn spec_formats_49_anchor_hash_chain() {
    let key = RootKey::new();
    let b1 = build_epoch(1);
    let s1 = statement(&key, 1, &b1, &[0; 32]);
    let f1 = verify_epoch_root(&key.sign(s1.clone()), &key.pin("pb-ledger-dev")).unwrap();
    let b2 = build_epoch(2);
    let f2 = verify_epoch_root(
        &key.sign(statement(&key, 2, &b2, &f1.anchor_hash)),
        &key.pin("pb-ledger-dev"),
    )
    .unwrap();
    assert_eq!(check_anchor_chain(&[f1.clone(), f2.clone()]), Ok(()));
    // Epoch 2 chained to the wrong predecessor; a missing epoch 1.
    let f2_bad = verify_epoch_root(
        &key.sign(statement(&key, 2, &b2, &[9; 32])),
        &key.pin("pb-ledger-dev"),
    )
    .unwrap();
    assert_eq!(
        check_anchor_chain(&[f1, f2_bad]),
        Err(InclusionError::AnchorChain(2))
    );
    assert_eq!(
        check_anchor_chain(&[f2]),
        Err(InclusionError::AnchorChain(2))
    );
}

fn facts_for(key: &RootKey, s: EpochRootStatement) -> EpochFacts {
    verify_epoch_root(&key.sign(s), &key.pin("pb-ledger-dev")).unwrap()
}

#[test]
fn spec_formats_49_7_leaf_set_must_match_every_root_fact() {
    let key = RootKey::new();
    let b1 = build_epoch(1);
    let b2 = build_epoch(2);
    // Right file hash (epoch 2's file) but the root is for epoch 1: n differs.
    let f = facts_for(&key, statement(&key, 1, &b2, &[0; 32]));
    assert_eq!(
        check_leaf_set(&f, &b2.file),
        Err(InclusionError::LeafSetMismatch(1))
    );
    // Right file, wrong leaf count in the root.
    let mut s = statement(&key, 1, &b1, &[0; 32]);
    s.leaf_count = 128;
    let f = facts_for(&key, s);
    assert_eq!(
        check_leaf_set(&f, &b1.file),
        Err(InclusionError::LeafSetMismatch(1))
    );
    // Right file, wrong epoch root.
    let mut s = statement(&key, 1, &b1, &[0; 32]);
    s.epoch_root = Hash32("ee".repeat(32));
    let f = facts_for(&key, s);
    assert_eq!(
        check_leaf_set(&f, &b1.file),
        Err(InclusionError::LeafSetMismatch(1))
    );
    // The root names an unparsable file by its hash.
    let junk = b"LSET\x02garbage".to_vec();
    let mut s = statement(&key, 1, &b1, &[0; 32]);
    s.leaf_set_hash = Hash32(hex::encode(sha2::Sha256::digest(&junk)));
    let f = facts_for(&key, s);
    assert!(matches!(
        check_leaf_set(&f, &junk),
        Err(InclusionError::LeafSet(1, _))
    ));
    // A one-byte change to the right file.
    let f = facts_for(&key, statement(&key, 1, &b1, &[0; 32]));
    let mut flipped = b1.file.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert_eq!(
        check_leaf_set(&f, &flipped),
        Err(InclusionError::LeafSetHash(1))
    );
}

#[test]
fn spec_formats_49_7_inclusion_proof_optional_but_exact_when_served() {
    let key = RootKey::new();
    let b = build_epoch(1);
    let f = facts_for(&key, statement(&key, 1, &b, &[0; 32]));
    let ls = check_leaf_set(&f, &b.file).unwrap();
    let leaves: Vec<H> = ls.pairs.iter().map(|p| p.1).collect();
    let r = b.records[1].clone();
    assert_eq!(r.proof, None);
    assert_eq!(check_inclusion(&r, &f, &ls), Ok(()));
    let full = proof_for(&leaves, r.index as usize);
    // One sibling short, one too many, an empty proof.
    for p in [
        full[..7].to_vec(),
        [full.clone(), vec![[0; 32]]].concat(),
        vec![],
    ] {
        let with = VerifiedRecord {
            proof: Some(p),
            ..r.clone()
        };
        assert_eq!(
            check_inclusion(&with, &f, &ls),
            Err(InclusionError::Proof(r.seq))
        );
    }
    // The last index of the epoch (a padding pair here) with its own proof folds.
    let last = 255usize;
    assert!(verify_proof(
        &f.epoch_root,
        &leaves[last],
        last as u64,
        256,
        &proof_for(&leaves, last)
    ));
    // A record claiming a padding pair's position.
    let pad_idx = (0..256u64)
        .find(|i| !b.records.iter().any(|x| x.index == *i))
        .unwrap();
    assert_eq!(
        check_inclusion(
            &VerifiedRecord {
                index: pad_idx,
                ..r.clone()
            },
            &f,
            &ls
        ),
        Err(InclusionError::Pair(r.seq))
    );
    // u64::MAX index does not wrap.
    assert_eq!(
        check_inclusion(
            &VerifiedRecord {
                index: u64::MAX,
                ..r.clone()
            },
            &f,
            &ls
        ),
        Err(InclusionError::Index(r.seq))
    );
}

#[test]
fn spec_formats_49_7_anchor_chain_edges() {
    let key = RootKey::new();
    // No epochs: nothing to chain (the CLI never calls it empty, nor reports it as checked).
    assert_eq!(check_anchor_chain(&[]), Ok(()));
    let b1 = build_epoch(1);
    let f1 = facts_for(&key, statement(&key, 1, &b1, &[0; 32]));
    assert_eq!(check_anchor_chain(std::slice::from_ref(&f1)), Ok(()));
    let b2 = build_epoch(2);
    let f2 = facts_for(&key, statement(&key, 2, &b2, &f1.anchor_hash));
    let b3 = build_epoch(3);
    let f3 = facts_for(&key, statement(&key, 3, &b3, &f2.anchor_hash));
    assert_eq!(
        check_anchor_chain(&[f1.clone(), f2.clone(), f3.clone()]),
        Ok(())
    );
    // A skipped epoch, a repeated epoch, reversed order.
    assert_eq!(
        check_anchor_chain(&[f1.clone(), f3.clone()]),
        Err(InclusionError::AnchorChain(3))
    );
    assert_eq!(
        check_anchor_chain(&[f1.clone(), f1.clone()]),
        Err(InclusionError::AnchorChain(1))
    );
    assert_eq!(
        check_anchor_chain(&[f2.clone(), f1.clone()]),
        Err(InclusionError::AnchorChain(2))
    );
    // Epoch 1 must chain from 32 zero bytes, and its leaf count is bound.
    let f1_bad = facts_for(&key, statement(&key, 1, &b1, &[1; 32]));
    assert_eq!(
        check_anchor_chain(&[f1_bad]),
        Err(InclusionError::AnchorChain(1))
    );
    let mut s = statement(&key, 1, &b1, &[0; 32]);
    s.anchor_hash = Hash32(hex::encode(anchor_hash(&[0; 32], &b1.root, 1, 512)));
    assert_eq!(
        check_anchor_chain(&[facts_for(&key, s)]),
        Err(InclusionError::AnchorChain(1))
    );
}

#[test]
fn spec_formats_49_6_root_version_pin_shape_and_hash_form() {
    let key = RootKey::new();
    let b = build_epoch(1);
    let pin = key.pin("pb-ledger-dev");
    let mut s = statement(&key, 1, &b, &[0; 32]);
    s.v = 2;
    assert_eq!(
        verify_epoch_root(&key.sign(s), &pin),
        Err(RootError::Version)
    );
    let root = key.sign(statement(&key, 1, &b, &[0; 32]));
    let mut pin2 = pin.clone();
    pin2.v = 2;
    assert_eq!(verify_epoch_root(&root, &pin2), Err(RootError::Version));
    // A pinned key of the wrong length, even when root_key_id is its hash.
    let short = key.pk()[..1000].to_vec();
    let mut bad = pin.clone();
    bad.keys[0].public_key = B64u::encode(&short);
    bad.keys[0].root_key_id = Hash32::of(&short);
    let mut s = statement(&key, 1, &b, &[0; 32]);
    s.root_key_id = Hash32::of(&short);
    assert_eq!(
        verify_epoch_root(&key.sign(s), &bad),
        Err(RootError::PinKey)
    );
    // A signature that is not base64url.
    let mut garbled = root.clone();
    garbled.sig = B64u("!!".into());
    assert_eq!(verify_epoch_root(&garbled, &pin), Err(RootError::Signature));
    // A correctly signed statement with an upper-case hash is malformed, never accepted.
    let mut s = statement(&key, 1, &b, &[0; 32]);
    s.epoch_root = Hash32(hex::encode(b.root).to_uppercase());
    assert_eq!(
        verify_epoch_root(&key.sign(s), &pin),
        Err(RootError::Malformed)
    );
}

#[test]
fn spec_formats_71_54_a_pin_never_repeats_a_root_key() {
    use caphub_verify::ledger::epoch::{check_pin, RootError};
    let a = RootKey::new();
    let b = RootKey::new();
    let mut p = a.pin("pb-ledger-dev");
    let kb = b.pin("pb-ledger-dev").keys.remove(0);
    let mut ka = p.keys[0].clone();
    p.keys.push(pb_formats::ledger::LedgerRootKey {
        from_epoch: 5,
        ..kb
    });
    assert_eq!(check_pin(&p), Ok(()));
    // A rotated-out key brought back later is refused.
    ka.from_epoch = 9;
    p.keys.push(ka);
    assert_eq!(check_pin(&p), Err(RootError::PinRepeatedKey));
}
