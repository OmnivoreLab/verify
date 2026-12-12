//! Ledger primitives at their boundaries (FORMATS §49.3 domains, P6 padding, P7 leaf sets and
//! inclusion), beyond pb-ledger's vectors.

use aws_lc_rs::hmac;
use caphub_verify::ledger::core::*;
use sha2::{Digest, Sha256};

fn h(b: u8) -> H {
    [b; 32]
}

fn sha(parts: &[&[u8]]) -> H {
    let mut d = Sha256::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

/// Siblings leaf→root for index i of a power-of-two tree.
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
fn spec_formats_49_3_domains_are_the_pinned_constants() {
    assert_eq!(pb_formats::ledger::LEAF_DOMAIN, b"pb-ledger-leaf-v1");
    assert_eq!(pb_formats::ledger::TAGKEY_DOMAIN, b"pb-ledger-tagkey-v1");
    let (t, c) = (h(1), h(2));
    assert_eq!(
        leaf(&Profile::V49, &t, &c),
        sha(&[&[0x00], b"pb-ledger-leaf-v1", &t, &c])
    );
    // tag-key commitment: domain ‖ u16be(len(stream)) ‖ stream ‖ tag_key.
    let key = [7u8; 32];
    assert_eq!(
        tag_key_commitment(&Profile::V49, "tenant:ab", &key),
        sha(&[b"pb-ledger-tagkey-v1", &[0, 9], b"tenant:ab", &key])
    );
    // The §49 commitment is not the legacy one.
    assert_ne!(
        tag_key_commitment(&Profile::V49, "tenant:ab", &key),
        tag_key_commitment(
            &Profile::Legacy {
                leaf_domain: b"pb-ledger-leaf".to_vec()
            },
            "tenant:ab",
            &key
        )
    );
}

#[test]
fn spec_formats_49_3_padding_leaves_are_domain_separated() {
    let pk = pad_key(b"secret", 5);
    let i = 3u32;
    let mac = |msg: &[&[u8]]| -> H {
        let k = hmac::Key::new(hmac::HMAC_SHA256, &pk);
        let mut c = hmac::Context::with_key(&k);
        for m in msg {
            c.update(m);
        }
        c.sign().as_ref().try_into().unwrap()
    };
    let raw = mac(&[b"leaf", &i.to_be_bytes()]);
    let (t, l) = pad_pair(&Profile::V49, &pk, i);
    assert_eq!(t, mac(&[b"tag", &i.to_be_bytes()]));
    assert_eq!(l, sha(&[&[0x02], &raw]));
    let (lt, ll) = pad_pair(
        &Profile::Legacy {
            leaf_domain: b"x".to_vec(),
        },
        &pk,
        i,
    );
    assert_eq!((lt, ll), (t, raw));
}

#[test]
fn spec_formats_49_merkle_root_only_for_powers_of_two() {
    let l: Vec<H> = (0..8).map(h).collect();
    assert_eq!(merkle_root(&[]), None);
    assert_eq!(merkle_root(&l[..1]), Some(l[0]));
    assert_eq!(merkle_root(&l[..2]), Some(node(&l[0], &l[1])));
    for n in [3, 5, 6, 7] {
        assert_eq!(merkle_root(&l[..n]), None, "{n} leaves");
    }
    assert_eq!(
        merkle_root(&l[..4]),
        Some(node(&node(&l[0], &l[1]), &node(&l[2], &l[3])))
    );
    // Leaf order matters.
    let mut swapped = l.clone();
    swapped.swap(0, 1);
    assert_ne!(merkle_root(&swapped), merkle_root(&l));
}

#[test]
fn spec_formats_49_proof_at_every_index_and_wrong_lengths() {
    let l: Vec<H> = (0..8).map(h).collect();
    let root = merkle_root(&l).unwrap();
    for i in 0..8 {
        let p = proof_for(&l, i);
        assert!(verify_proof(&root, &l[i], i as u64, 8, &p), "index {i}");
        // Short, long and wrong-sibling proofs fail.
        assert!(!verify_proof(&root, &l[i], i as u64, 8, &p[..2]));
        let mut long = p.clone();
        long.push(h(0));
        assert!(!verify_proof(&root, &l[i], i as u64, 8, &long));
        let mut bad = p.clone();
        bad[1][0] ^= 1;
        assert!(!verify_proof(&root, &l[i], i as u64, 8, &bad));
    }
    // The last index with another index's proof, and an index at leaf_count.
    let p7 = proof_for(&l, 7);
    assert!(!verify_proof(&root, &l[7], 6, 8, &p7));
    assert!(!verify_proof(&root, &l[7], 8, 8, &p7));
    // A wrong leaf_count changes the expected length.
    assert!(!verify_proof(&root, &l[7], 7, 16, &p7));
    assert!(!verify_proof(&root, &l[7], 7, 4, &p7));
    // Single-leaf tree: empty proof, root is the leaf.
    assert!(verify_proof(&l[3], &l[3], 0, 1, &[]));
    assert!(!verify_proof(&l[3], &l[3], 0, 0, &[]));
}

fn lset(n: u64, leaf_count: u32, buckets: &[u32], pairs: &[(H, H)]) -> Vec<u8> {
    let mut f = b"LSET".to_vec();
    f.push(1);
    f.extend(n.to_be_bytes());
    f.extend(leaf_count.to_be_bytes());
    f.extend(300u32.to_be_bytes());
    f.push(buckets.len() as u8);
    for b in buckets {
        f.extend(b.to_be_bytes());
    }
    for (t, l) in pairs {
        f.extend(t);
        f.extend(l);
    }
    f
}

fn pairs(n: u8) -> Vec<(H, H)> {
    (1..=n).map(|i| (h(i), h(100 + i))).collect()
}

#[test]
fn spec_formats_49_leaf_set_parses_any_listed_bucket() {
    let p = pairs(4);
    let ls = LeafSet::parse(&lset(9, 4, &[2, 4, 8], &p)).unwrap();
    assert_eq!(ls.n, 9);
    assert_eq!(ls.epoch_seconds, 300);
    assert_eq!(ls.buckets, vec![2, 4, 8]);
    assert_eq!(ls.pairs, p);
    assert_eq!(
        ls.root(),
        merkle_root(&p.iter().map(|x| x.1).collect::<Vec<_>>())
    );
    // A one-leaf epoch.
    let one = LeafSet::parse(&lset(1, 1, &[1], &pairs(1))).unwrap();
    assert_eq!(one.root(), Some(h(101)));
}

#[test]
fn spec_formats_49_leaf_set_boundaries_are_refused() {
    let p = pairs(4);
    let bad = |f: Vec<u8>, why: &'static str| {
        assert_eq!(LeafSet::parse(&f), Err(LeafSetError::Bad(why)), "{why}");
    };
    bad(lset(1, 4, &[], &p), "buckets");
    bad(lset(1, 4, &[4, 6], &p), "buckets");
    bad(lset(1, 4, &[8, 4], &p), "buckets");
    bad(lset(1, 4, &[8], &p), "leaf count not a bucket");
    bad(lset(1, 8, &[4, 8], &p), "length");
    let mut truncated = lset(1, 4, &[4], &p);
    truncated.pop();
    bad(truncated, "length");
    let mut extra = lset(1, 4, &[4], &p);
    extra.push(0);
    bad(extra, "length");
    let mut equal = p.clone();
    equal[2].0 = equal[1].0;
    bad(lset(1, 4, &[4], &equal), "tags not strictly ascending");
    let mut desc = p.clone();
    desc.swap(0, 3);
    bad(lset(1, 4, &[4], &desc), "tags not strictly ascending");
    bad(lset(0, 4, &[4], &p), "epoch 0");
    let mut v2 = lset(1, 4, &[4], &p);
    v2[4] = 2;
    bad(v2, "version");
    // k says three buckets but the file ends after two.
    let mut short = lset(1, 4, &[4], &[]);
    short[21] = 3;
    short.extend(8u32.to_be_bytes());
    bad(short, "short buckets");
}

#[test]
fn spec_formats_49_bucket_for_picks_the_smallest_fit() {
    let b = [4, 8, 16];
    assert_eq!(bucket_for(&b, 0), Some(4));
    assert_eq!(bucket_for(&b, 4), Some(4));
    assert_eq!(bucket_for(&b, 5), Some(8));
    assert_eq!(bucket_for(&b, 16), Some(16));
    assert_eq!(bucket_for(&b, 17), None);
    assert_eq!(bucket_for(&[8, 4], 1), None);
    assert_eq!(bucket_for(&[], 1), None);
}

#[test]
fn spec_formats_49_2_hashes_are_0x_and_64_hex() {
    let s = format!("0x{}", "ab".repeat(32));
    assert_eq!(parse_hash(&s), Some([0xab; 32]));
    for bad in [
        "ab".repeat(32),
        format!("0X{}", "ab".repeat(32)),
        format!("0x{}", "ab".repeat(31)),
        format!("0x{}a", "ab".repeat(31)),
        format!("0x{}", "ab".repeat(33)),
        format!("0x{}zz", "ab".repeat(31)),
        format!(" 0x{}", "ab".repeat(32)),
    ] {
        assert_eq!(parse_hash(&bad), None, "{bad:?}");
    }
}
