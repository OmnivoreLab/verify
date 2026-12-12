//! Proof-ledger primitives (FORMATS §49; pb-ledger core/commit.go, merkle.go, epoch.go,
//! leafset.go, verify/tagcommit.go). Byte layouts are copied exactly; integers are big-endian.
//!
//! `Profile::Legacy` is pb-ledger's current code and vectors (unversioned tag-key domain, raw
//! padding leaves). The §49 profile (versioned, length-prefixed tag-key commitment, `0x02`-prefixed
//! padding leaves, pinned `pb-ledger-leaf-v1`) is added with pb-formats' ledger constants once they
//! are in a tag this crate pins; the functions here already take the profile as a parameter.

use aws_lc_rs::hmac;
use sha2::{Digest, Sha256};

pub type H = [u8; 32];

/// Which formula set to use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Profile {
    /// pb-ledger as of efe6a9b/07e128e: leaf domain from configuration.
    Legacy { leaf_domain: Vec<u8> },
    /// FORMATS §49 (contracts-v0.24): pinned constants from pb-formats `ledger`.
    V49,
}

impl Profile {
    fn leaf_domain(&self) -> &[u8] {
        match self {
            Profile::Legacy { leaf_domain } => leaf_domain,
            Profile::V49 => pb_formats::ledger::LEAF_DOMAIN,
        }
    }
}

fn sha256(parts: &[&[u8]]) -> H {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hmac256(key: &[u8], parts: &[&[u8]]) -> H {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut c = hmac::Context::with_key(&k);
    for p in parts {
        c.update(p);
    }
    c.sign().as_ref().try_into().expect("32-byte HMAC-SHA256")
}

/// `c = HMAC-SHA256(salt, JCS(event) ‖ u64be(seq) ‖ prev)`.
pub fn commitment(salt: &[u8], event_jcs: &[u8], seq: u64, prev: &H) -> H {
    hmac256(salt, &[event_jcs, &seq.to_be_bytes(), prev])
}

/// `tag = HMAC-SHA256(tag_key, u64be(seq))`.
pub fn tag(tag_key: &[u8], seq: u64) -> H {
    hmac256(tag_key, &[&seq.to_be_bytes()])
}

/// `leaf = SHA-256(0x00 ‖ leaf_domain ‖ tag ‖ c)`.
pub fn leaf(p: &Profile, tag: &H, c: &H) -> H {
    sha256(&[&[0x00], p.leaf_domain(), tag, c])
}

/// `node = SHA-256(0x01 ‖ left ‖ right)`.
pub fn node(l: &H, r: &H) -> H {
    sha256(&[&[0x01], l, r])
}

/// `pad_key_n = HMAC(padding_secret, "pad" ‖ u64be(n))`.
pub fn pad_key(padding_secret: &[u8], n: u64) -> H {
    hmac256(padding_secret, &[b"pad", &n.to_be_bytes()])
}

/// Padding pair i of an epoch: `(HMAC(pad_key, "tag" ‖ u32be(i)), HMAC(pad_key, "leaf" ‖ u32be(i)))`.
pub fn pad_pair(p: &Profile, pad_key: &H, i: u32) -> (H, H) {
    let t = hmac256(pad_key, &[b"tag", &i.to_be_bytes()]);
    let raw = hmac256(pad_key, &[b"leaf", &i.to_be_bytes()]);
    match p {
        Profile::Legacy { .. } => (t, raw),
        // §49 P6: padding leaves are domain-separated from nodes (0x01) and real leaves (0x00).
        Profile::V49 => (t, sha256(&[&[0x02], &raw])),
    }
}

/// Root of a power-of-two list of leaves; None for an empty or non-power-of-two list.
pub fn merkle_root(leaves: &[H]) -> Option<H> {
    if leaves.is_empty() || !leaves.len().is_power_of_two() {
        return None;
    }
    let mut level: Vec<H> = leaves.to_vec();
    while level.len() > 1 {
        level = level.chunks(2).map(|c| node(&c[0], &c[1])).collect();
    }
    Some(level[0])
}

/// Inclusion proof check: `leaf_count` a power of two, `index < leaf_count`,
/// `len(proof) = log2(leaf_count)`, siblings folded leaf→root with direction from `index` bits
/// (LSB first; bit set = the current node is the right child). `root` and `leaf_count` must come
/// from the anchor, never from the server.
pub fn verify_proof(root: &H, leaf: &H, index: u64, leaf_count: u64, proof: &[H]) -> bool {
    if leaf_count == 0 || !leaf_count.is_power_of_two() || index >= leaf_count {
        return false;
    }
    if proof.len() as u32 != leaf_count.trailing_zeros() {
        return false;
    }
    let mut cur = *leaf;
    for (i, sib) in proof.iter().enumerate() {
        cur = if (index >> i) & 1 == 1 {
            node(sib, &cur)
        } else {
            node(&cur, sib)
        };
    }
    cur == *root
}

/// `anchor_hash_n = SHA-256(0x03 ‖ anchor_hash_{n−1} ‖ epoch_root ‖ u64be(n) ‖ u32be(leaf_count))`.
pub fn anchor_hash(prev: &H, epoch_root: &H, n: u64, leaf_count: u32) -> H {
    sha256(&[
        &[0x03],
        prev,
        epoch_root,
        &n.to_be_bytes(),
        &leaf_count.to_be_bytes(),
    ])
}

/// Tag-key commitment carried by record 1 of every stream.
/// Legacy: `SHA-256("caphub-ledger-tagkey" ‖ stream ‖ tag_key)`.
pub fn tag_key_commitment(p: &Profile, stream: &str, tag_key: &[u8]) -> H {
    match p {
        Profile::Legacy { .. } => sha256(&[b"caphub-ledger-tagkey", stream.as_bytes(), tag_key]),
        // §49 P3: versioned domain, length-prefixed stream (u16be), tag key exactly 32 bytes
        // (`verify_stream` refuses any other length).
        Profile::V49 => {
            let len = u16::try_from(stream.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes();
            sha256(&[
                pb_formats::ledger::TAGKEY_DOMAIN,
                &len,
                stream.as_bytes(),
                tag_key,
            ])
        }
    }
}

/// A parsed leaf-set file (`"LSET" ‖ u8 1 ‖ u64 n ‖ u32 leafCount ‖ u32 epoch_seconds ‖ u8 k ‖
/// k×u32 buckets ‖ leafCount×(tag ‖ leaf)`).
#[derive(Clone, Debug, PartialEq)]
pub struct LeafSet {
    pub n: u64,
    pub epoch_seconds: u32,
    pub buckets: Vec<u32>,
    pub pairs: Vec<(H, H)>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LeafSetError {
    #[error("leaf set: {0}")]
    Bad(&'static str),
}

pub const LEAFSET_HEADER: usize = 22;

impl LeafSet {
    /// Parses and validates a leaf-set file exactly as pb-ledger's decoder does.
    pub fn parse(b: &[u8]) -> Result<LeafSet, LeafSetError> {
        let bad = |m| Err(LeafSetError::Bad(m));
        if b.len() < LEAFSET_HEADER {
            return bad("short header");
        }
        if &b[0..4] != b"LSET" {
            return bad("magic");
        }
        if b[4] != 1 {
            return bad("version");
        }
        let n = u64::from_be_bytes(b[5..13].try_into().expect("8"));
        let leaf_count = u32::from_be_bytes(b[13..17].try_into().expect("4"));
        let epoch_seconds = u32::from_be_bytes(b[17..21].try_into().expect("4"));
        let k = usize::from(b[21]);
        if n == 0 {
            return bad("epoch 0");
        }
        if epoch_seconds == 0 {
            return bad("epoch_seconds 0");
        }
        let bucket_end = LEAFSET_HEADER + 4 * k;
        if b.len() < bucket_end {
            return bad("short buckets");
        }
        let buckets: Vec<u32> = b[LEAFSET_HEADER..bucket_end]
            .chunks(4)
            .map(|c| u32::from_be_bytes(c.try_into().expect("4")))
            .collect();
        if !buckets_valid(&buckets) {
            return bad("buckets");
        }
        if !buckets.contains(&leaf_count) {
            return bad("leaf count not a bucket");
        }
        let want = bucket_end as u64 + 64 * u64::from(leaf_count);
        if b.len() as u64 != want {
            return bad("length");
        }
        let pairs: Vec<(H, H)> = b[bucket_end..]
            .chunks(64)
            .map(|c| {
                (
                    c[..32].try_into().expect("32"),
                    c[32..].try_into().expect("32"),
                )
            })
            .collect();
        if !pairs.windows(2).all(|w| w[0].0 < w[1].0) {
            return bad("tags not strictly ascending");
        }
        Ok(LeafSet {
            n,
            epoch_seconds,
            buckets,
            pairs,
        })
    }

    pub fn root(&self) -> Option<H> {
        merkle_root(&self.pairs.iter().map(|p| p.1).collect::<Vec<_>>())
    }
}

/// Buckets are valid if non-empty, powers of two and strictly ascending.
pub fn buckets_valid(buckets: &[u32]) -> bool {
    !buckets.is_empty()
        && buckets.iter().all(|x| x.is_power_of_two())
        && buckets.windows(2).all(|w| w[0] < w[1])
}

/// The smallest bucket that holds `count` leaves (an empty epoch takes the smallest); None for an
/// invalid bucket list or a count above the largest bucket.
pub fn bucket_for(buckets: &[u32], count: u64) -> Option<u32> {
    if !buckets_valid(buckets) {
        return None;
    }
    buckets
        .iter()
        .copied()
        .find(|b| u64::from(*b) >= count.max(1))
}

/// A ledger hash as pb-ledger serves it (FORMATS §49 P2, frozen): `"0x"` + 64 hex.
pub fn parse_hash(s: &str) -> Option<H> {
    let h = s.strip_prefix("0x")?;
    if h.len() != 64 {
        return None;
    }
    hex::decode(h).ok()?.try_into().ok()
}

/// Arbitrary `0x`-hex bytes (vectors and leaf-set files).
pub fn parse_hex_bytes(s: &str) -> Option<Vec<u8>> {
    hex::decode(s.strip_prefix("0x")?).ok()
}
