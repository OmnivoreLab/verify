//! Epoch roots and inclusion (FORMATS §49.4–49.7, P7). An epoch's facts (root, leaf count, anchor
//! hash, leaf-set hash) come from a signed `EpochRoot` checked against the pinned ledger root key,
//! and are cross-checked against the anchor contract's stored values when a chain reader is
//! available. Never from the ledger's read API.

use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65};
use pb_formats::canonical::canonical_bytes;
use pb_formats::common::{B64u, Hash32, FORMAT_VERSION};
use pb_formats::ledger::{EpochRoot, LedgerRootKeyPin, ROOT_SIGNING_PREFIX};
use sha2::{Digest, Sha256};

use super::core::{anchor_hash, verify_proof, LeafSet, H};
use super::stream::VerifiedRecord;

pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;

/// What a verified epoch establishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochFacts {
    pub n: u64,
    pub epoch_root: H,
    pub anchor_hash: H,
    pub leaf_count: u32,
    pub leaf_set_hash: H,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RootError {
    #[error("unknown format version")]
    Version,
    #[error("root is for log {got}, the pinned key is for {want}")]
    LogId { want: String, got: String },
    #[error("pinned public key is not a raw ML-DSA-65 key matching its root_key_id")]
    PinKey,
    #[error("the pin lists no root keys")]
    PinNoKeys,
    #[error("the pin's first root key must start at epoch 1")]
    PinFirstEpoch,
    #[error("the pin's from_epoch values must strictly increase")]
    PinOrder,
    #[error("the pin repeats a root key (FORMATS §71.54)")]
    PinRepeatedKey,
    #[error("root names key {0}, not the key pinned for its epoch")]
    KeyId(String),
    #[error("statement hash fields are malformed")]
    Malformed,
    #[error("ML-DSA-65 signature does not verify with the pinned ledger root key")]
    Signature,
}

fn h32(h: &Hash32) -> Option<H> {
    if !h.is_valid() {
        return None;
    }
    hex::decode(&h.0).ok()?.try_into().ok()
}

/// FORMATS §71.49: the pin lists every root key, oldest first; the first starts at epoch 1 and
/// `from_epoch` strictly increases; each key is a raw ML-DSA-65 key matching its `root_key_id`.
/// Checked when the pin is loaded, and again by [`verify_epoch_root`].
pub fn check_pin(pin: &LedgerRootKeyPin) -> Result<(), RootError> {
    if pin.v != FORMAT_VERSION {
        return Err(RootError::Version);
    }
    let first = pin.keys.first().ok_or(RootError::PinNoKeys)?;
    if first.from_epoch != 1 {
        return Err(RootError::PinFirstEpoch);
    }
    if pin
        .keys
        .windows(2)
        .any(|w| w[1].from_epoch <= w[0].from_epoch)
    {
        return Err(RootError::PinOrder);
    }
    // §71.54: no key comes back after a rotation (by id or by key bytes).
    let mut ids = std::collections::BTreeSet::new();
    let mut pks = std::collections::BTreeSet::new();
    if !pin
        .keys
        .iter()
        .all(|k| ids.insert(&k.root_key_id.0) && pks.insert(&k.public_key.0))
    {
        return Err(RootError::PinRepeatedKey);
    }
    for k in &pin.keys {
        let pk = k.public_key.decode().map_err(|_| RootError::PinKey)?;
        if pk.len() != ML_DSA_65_PUBLIC_KEY_LEN || Hash32::of(&pk) != k.root_key_id {
            return Err(RootError::PinKey);
        }
    }
    Ok(())
}

/// FORMATS §49.6, §71.49: `sig` = ML-DSA-65 (pure, empty context) over `ROOT_SIGNING_PREFIX ‖
/// canonical(statement)` by the key pinned in `signing-box/release/ledger-root-key.<env>.json` for
/// the root's epoch: the one with the largest `from_epoch` ≤ epoch (epochs between entries belong
/// to the earlier key).
pub fn verify_epoch_root(
    root: &EpochRoot,
    pin: &LedgerRootKeyPin,
) -> Result<EpochFacts, RootError> {
    let s = &root.statement;
    if s.v != FORMAT_VERSION {
        return Err(RootError::Version);
    }
    check_pin(pin)?;
    if s.log_id != pin.log_id {
        return Err(RootError::LogId {
            want: pin.log_id.clone(),
            got: crate::cli::clean(&s.log_id),
        });
    }
    // check_pin: the first key starts at 1, so every epoch >= 1 has one (epoch 0 never parses).
    let key = pin
        .keys
        .iter()
        .rev()
        .find(|k| k.from_epoch <= s.epoch)
        .ok_or(RootError::Malformed)?;
    let pk = key.public_key.decode().map_err(|_| RootError::PinKey)?;
    if s.root_key_id != key.root_key_id {
        return Err(RootError::KeyId(crate::cli::clean(&s.root_key_id.0)));
    }
    let body = canonical_bytes(s).map_err(|_| RootError::Malformed)?;
    let msg = [ROOT_SIGNING_PREFIX, &body].concat();
    let sig = root.sig.decode().map_err(|_| RootError::Signature)?;
    UnparsedPublicKey::new(&ML_DSA_65, &pk)
        .verify(&msg, &sig)
        .map_err(|_| RootError::Signature)?;
    Ok(EpochFacts {
        n: s.epoch,
        epoch_root: h32(&s.epoch_root).ok_or(RootError::Malformed)?,
        anchor_hash: h32(&s.anchor_hash).ok_or(RootError::Malformed)?,
        leaf_count: s.leaf_count,
        leaf_set_hash: h32(&s.leaf_set_hash).ok_or(RootError::Malformed)?,
    })
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum InclusionError {
    #[error("epoch {0}: leaf-set file hash differs from the epoch root's leaf_set_hash")]
    LeafSetHash(u64),
    #[error("epoch {0}: {1}")]
    LeafSet(u64, String),
    #[error("epoch {0}: leaf set does not match the epoch root (number, count or root)")]
    LeafSetMismatch(u64),
    #[error("seq {0}: not published in epoch {1}")]
    NotInEpoch(u64, u64),
    #[error("seq {0}: index outside the epoch")]
    Index(u64),
    #[error("seq {0}: the leaf set holds a different pair at its index")]
    Pair(u64),
    #[error("seq {0}: inclusion proof does not reach the epoch root")]
    Proof(u64),
    #[error("epoch {0}: anchor hash does not follow from the previous epoch")]
    AnchorChain(u64),
}

/// Parses an epoch's leaf-set file and checks it against verified epoch facts.
pub fn check_leaf_set(f: &EpochFacts, file: &[u8]) -> Result<LeafSet, InclusionError> {
    if H::from(Sha256::digest(file)) != f.leaf_set_hash {
        return Err(InclusionError::LeafSetHash(f.n));
    }
    let ls = LeafSet::parse(file).map_err(|e| InclusionError::LeafSet(f.n, e.to_string()))?;
    if ls.n != f.n
        || ls.pairs.len() as u64 != u64::from(f.leaf_count)
        || ls.root() != Some(f.epoch_root)
    {
        return Err(InclusionError::LeafSetMismatch(f.n));
    }
    Ok(ls)
}

/// One verified record is in the verified epoch: its (tag, leaf) is the pair at its index in the
/// epoch's leaf set, and a served proof (if any) folds to the epoch root.
pub fn check_inclusion(
    r: &VerifiedRecord,
    f: &EpochFacts,
    ls: &LeafSet,
) -> Result<(), InclusionError> {
    if r.epoch != Some(f.n) {
        return Err(InclusionError::NotInEpoch(r.seq, f.n));
    }
    let pair = ls
        .pairs
        .get(usize::try_from(r.index).map_err(|_| InclusionError::Index(r.seq))?)
        .ok_or(InclusionError::Index(r.seq))?;
    if *pair != (r.tag, r.leaf) {
        return Err(InclusionError::Pair(r.seq));
    }
    if let Some(p) = &r.proof {
        if !verify_proof(&f.epoch_root, &r.leaf, r.index, u64::from(f.leaf_count), p) {
            return Err(InclusionError::Proof(r.seq));
        }
    }
    Ok(())
}

/// The anchor-hash chain over consecutive epochs from 1 (`anchor_hash_0` = 32 zero bytes).
pub fn check_anchor_chain(epochs: &[EpochFacts]) -> Result<(), InclusionError> {
    let mut prev = [0u8; 32];
    for (i, f) in epochs.iter().enumerate() {
        if f.n != i as u64 + 1
            || anchor_hash(&prev, &f.epoch_root, f.n, f.leaf_count) != f.anchor_hash
        {
            return Err(InclusionError::AnchorChain(f.n));
        }
        prev = f.anchor_hash;
    }
    Ok(())
}

/// Parses a signed root file (FORMATS §49.6) strictly: exactly the `EpochRoot` fields (unknown or
/// duplicate keys refused by the contract type), hashes as 64 lowercase hex without `0x`, epoch
/// and closed_at within I-JSON's safe integers, a
/// power-of-two leaf count, and `sig` as unpadded base64url of an ML-DSA-65 signature (3309 bytes).
pub fn parse_epoch_root(b: &[u8]) -> Result<EpochRoot, String> {
    let r: EpochRoot = pb_formats::canonical::from_slice_checked(b).map_err(|e| e.to_string())?;
    let s = &r.statement;
    for (name, h) in [
        ("epoch_root", &s.epoch_root),
        ("anchor_hash", &s.anchor_hash),
        ("leaf_set_hash", &s.leaf_set_hash),
        ("root_key_id", &s.root_key_id),
    ] {
        if h32(h).is_none() {
            return Err(format!("{name} is not 64 lowercase hex"));
        }
    }
    if s.v != FORMAT_VERSION {
        return Err(format!("unknown version {}", s.v));
    }
    if s.epoch == 0 || !s.leaf_count.is_power_of_two() {
        return Err("epoch 0 or leaf_count not a power of two".into());
    }
    // I-JSON integers (§49.1): epoch 1..=2^53−1, closed_at 0..=2^53−1 (UnixMillis is i64, so a
    // negative or huge value would otherwise reach the signature check).
    const MAX_SAFE: u64 = (1 << 53) - 1;
    if s.epoch > MAX_SAFE || !(0..=MAX_SAFE as i64).contains(&s.closed_at) {
        return Err("epoch or closed_at outside 0..=2^53-1".into());
    }
    match r.sig.decode() {
        Ok(sig) if sig.len() == ML_DSA_65_SIGNATURE_LEN && B64u::encode(&sig) == r.sig => {}
        _ => return Err("sig is not unpadded base64url of a 3309-byte signature".into()),
    }
    Ok(r)
}

pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
