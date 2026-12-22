//! The ledger's PUBLIC STORE (pb-ledger publicstore/dir.go, roots.go) and
//! the inclusion check against it ("Box records carry tag, leaf, epoch and idx, so
//! the watcher checks inclusion against signed epoch roots").
//!
//! Store objects, all write-once, under a directory or an https base (staging: the S3 public
//! bucket plus its configured key prefix):
//! - `epochs/<n>.root.json`: the signed `EpochRoot` (`n` canonical decimal, no leading zeros);
//! - `leafsets/<64 lowercase hex>`: the LSET file, named by its own SHA-256 (= `leaf_set_hash`).
//!
//! Per epoch: root → `verify_epoch_root` under the pin → leaf set by the SIGNED hash →
//! `check_leaf_set` (hash, number, count, Merkle root). Per record: `pairs[idx] == (tag, leaf)`.
//! The leaf itself is not recomputed: it commits to the record's salt and previous commitment,
//! which the watcher is not served; so this proves "the served leaf is in the signed set".

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use pb_formats::ledger::LedgerRootKeyPin;

use super::core::{LeafSet, H};
use super::epoch::{self, EpochFacts};

/// Largest root file read (ledger: ≤ 64 KiB).
const MAX_ROOT: usize = 64 << 10;
/// Largest leaf-set file read.
const MAX_LEAFSET: usize = 64 << 20;

/// Where the public store is.
pub enum Store {
    Dir(PathBuf),
    Https {
        ep: crate::ct::Endpoint,
        cfg: Arc<rustls::ClientConfig>,
        timeout: Duration,
    },
}

impl Store {
    /// `https://host[:port][/prefix]` or a local directory (a read-only mount of the store).
    pub fn open(s: &str, timeout: Duration) -> Result<Store, String> {
        if s.starts_with("https://") {
            let ep = crate::ct::Endpoint::parse(s.trim_end_matches('/'))
                .map_err(|e| format!("--public-store: {e}"))?;
            let cfg = crate::ct::client_config().map_err(|e| format!("--public-store: {e}"))?;
            Ok(Store::Https { ep, cfg, timeout })
        } else if s.contains("://") {
            Err("--public-store must be a directory or an https:// base".into())
        } else {
            let p = PathBuf::from(s);
            if !p.is_dir() {
                return Err(format!("--public-store {s}: not a directory"));
            }
            Ok(Store::Dir(p))
        }
    }

    /// True for an https store (named as such in the run's gaps on dev).
    pub fn is_https(&self) -> bool {
        matches!(self, Store::Https { .. })
    }

    /// One object: `Ok(None)` when it is not (yet) published.
    fn get(&self, key: &str, max: usize) -> Result<Option<Vec<u8>>, String> {
        match self {
            Store::Dir(d) => {
                let p = d.join(key);
                let m = match std::fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(format!("{key}: {e}")),
                };
                if !m.file_type().is_file() || m.len() > max as u64 {
                    return Err(format!("{key}: not a regular file of at most {max} bytes"));
                }
                std::fs::read(&p)
                    .map(Some)
                    .map_err(|e| format!("{key}: {e}"))
            }
            Store::Https { ep, cfg, timeout } => {
                let (status, _, body) =
                    crate::ct::request(ep, cfg, &format!("/{key}"), "", *timeout, max)
                        .map_err(|e| format!("{key}: {e}"))?;
                match status {
                    200 => Ok(Some(body)),
                    // Anonymous reads of a missing key: 403 (no ListBucket) or 404.
                    403 | 404 => Ok(None),
                    s => Err(format!("{key}: HTTP status {s}")),
                }
            }
        }
    }
}

/// One served box record's inclusion claim.
#[derive(Clone, Debug)]
pub struct Claim {
    pub subject: String,
    pub epoch: u64,
    pub idx: u64,
    pub tag: H,
    pub leaf: H,
}

/// Why a claim was not proven. `Missing` = not published (yet); `Bad` = refuted (forged or foreign
/// root, edited leaf set, a pair that is not the served one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fail {
    Missing(String),
    Bad(String),
}

/// Checks claims against the store under `pin`, one verified epoch (root + leaf set) at a time.
pub struct Checker<'a> {
    store: &'a Store,
    pin: &'a LedgerRootKeyPin,
    epochs: BTreeMap<u64, Result<(EpochFacts, LeafSet), Fail>>,
}

impl<'a> Checker<'a> {
    pub fn new(store: &'a Store, pin: &'a LedgerRootKeyPin) -> Result<Self, String> {
        epoch::check_pin(pin).map_err(|e| format!("ledger root pin: {e}"))?;
        Ok(Checker {
            store,
            pin,
            epochs: BTreeMap::new(),
        })
    }

    fn load(&self, n: u64) -> Result<(EpochFacts, LeafSet), Fail> {
        let key = format!("epochs/{n}.root.json");
        let raw = self
            .store
            .get(&key, MAX_ROOT)
            .map_err(Fail::Missing)?
            .ok_or_else(|| Fail::Missing(format!("{key} is not published")))?;
        let root = epoch::parse_epoch_root(&raw).map_err(|e| Fail::Bad(format!("{key}: {e}")))?;
        if root.statement.epoch != n {
            return Err(Fail::Bad(format!(
                "{key} holds the root of epoch {}",
                root.statement.epoch
            )));
        }
        let facts = epoch::verify_epoch_root(&root, self.pin)
            .map_err(|e| Fail::Bad(format!("{key}: {e}")))?;
        let lkey = format!("leafsets/{}", hex::encode(facts.leaf_set_hash));
        let file = self
            .store
            .get(&lkey, MAX_LEAFSET)
            .map_err(Fail::Missing)?
            .ok_or_else(|| Fail::Missing(format!("{lkey} (epoch {n}) is not published")))?;
        let ls = epoch::check_leaf_set(&facts, &file).map_err(|e| Fail::Bad(e.to_string()))?;
        Ok((facts, ls))
    }

    /// Proves one claim: its epoch's root verifies under the pin, its leaf set is the signed one,
    /// and the pair at `idx` is exactly (tag, leaf).
    pub fn check(&mut self, c: &Claim) -> Result<(), Fail> {
        if !self.epochs.contains_key(&c.epoch) {
            let r = self.load(c.epoch);
            self.epochs.insert(c.epoch, r);
        }
        let (_, ls) = self.epochs[&c.epoch].as_ref().map_err(Clone::clone)?;
        let pair = usize::try_from(c.idx)
            .ok()
            .and_then(|i| ls.pairs.get(i))
            .ok_or_else(|| {
                Fail::Bad(format!(
                    "{}: idx {} is outside epoch {}'s leaf set",
                    c.subject, c.idx, c.epoch
                ))
            })?;
        if *pair != (c.tag, c.leaf) {
            return Err(Fail::Bad(format!(
                "{}: epoch {}'s signed leaf set holds a different pair at idx {}",
                c.subject, c.epoch, c.idx
            )));
        }
        Ok(())
    }

    /// The anchor-hash chain over every epoch 1..=max this run verified, if it holds them all
    /// (else `None`: a named gap, never a pass). The on-chain anchor itself stays a named gap.
    pub fn anchor_chain(&self) -> Option<Result<(), Fail>> {
        let max = *self.epochs.keys().max()?;
        let mut all = Vec::new();
        for n in 1..=max {
            match self.epochs.get(&n) {
                Some(Ok((f, _))) => all.push(f.clone()),
                _ => return None,
            }
        }
        Some(epoch::check_anchor_chain(&all).map_err(|e| Fail::Bad(e.to_string())))
    }

    /// Loads every epoch 1..=max (so the anchor chain can be checked): call before
    /// [`Checker::anchor_chain`] with the highest epoch any claim names.
    pub fn load_through(&mut self, max: u64) {
        for n in 1..=max {
            if !self.epochs.contains_key(&n) {
                let r = self.load(n);
                self.epochs.insert(n, r);
            }
        }
    }
}
