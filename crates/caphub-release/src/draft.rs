//! Entry drafts (FORMATS §7, §24.6): the exact entry to upload, collected signature by signature
//! on each signer's machine. The draft file is the entry's canonical JSON; its signing bytes
//! (`LogEntry::signing_bytes`, signatures cleared) never change while signatures are added.

use std::path::Path;

use pb_formats::canonical::canonical_bytes;
use pb_formats::releaselog::{EntryBody, EntrySignature, KeySetMember, LogEntry};
use pb_formats::{B64u, Hash32, UnixMillis, FORMAT_VERSION};

use crate::keys::{sign_checked, KeyError, Signer};
use crate::log::{LogError, LogView};

#[derive(Debug, thiserror::Error)]
pub enum DraftError {
    #[error(transparent)]
    Log(#[from] LogError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("{0}")]
    Io(String),
    #[error("the draft is not a release-log entry: {0}")]
    Parse(String),
    #[error("{0} is not a member of the key set")]
    NotMember(String),
    #[error("key for {0} does not match the key set's public key or algorithm")]
    WrongKey(String),
    #[error("{0} has already signed this draft")]
    AlreadySigned(String),
    #[error("the watcher's off-only key may sign off_switch only")]
    WatcherKeyMisuse,
    #[error("the signature by {0} already on the draft does not verify: the draft was changed after it was signed")]
    BadExistingSignature(String),
}

/// A new draft for `body`: the next seq and prev_hash from a fresh read of the log.
pub fn next(
    view: &LogView,
    body: EntryBody,
    created_at: UnixMillis,
) -> Result<LogEntry, DraftError> {
    let (seq, head) = view.head()?;
    Ok(LogEntry {
        v: FORMAT_VERSION,
        log_id: view.log_id()?.clone(),
        seq: seq + 1,
        prev_hash: Some(head.clone()),
        created_at,
        body,
        signatures: Vec::new(),
    })
}

/// The same draft rebased onto the log's current head (after another entry landed first, §24.6).
/// Signatures are dropped: seq and prev_hash are inside the signed bytes.
pub fn rebase(view: &LogView, entry: &LogEntry) -> Result<LogEntry, DraftError> {
    next(view, entry.body.clone(), entry.created_at)
}

/// Every signature already on the draft is by a member and verifies over these signing bytes: a
/// body or header changed after someone signed is refused, never co-signed.
pub fn verify_existing(entry: &LogEntry, members: &[KeySetMember]) -> Result<(), DraftError> {
    let msg = entry
        .signing_bytes()
        .map_err(|e| DraftError::Parse(e.to_string()))?;
    for s in &entry.signatures {
        let bad = || DraftError::BadExistingSignature(s.signer.clone());
        let m = members.iter().find(|m| m.id == s.signer).ok_or_else(bad)?;
        let pk = m.public_key.decode().map_err(|_| bad())?;
        let sig = s.sig.decode().map_err(|_| bad())?;
        if m.alg != s.alg || !pb_releaselog::sig::verify(m.alg, &pk, &msg, &sig) {
            return Err(bad());
        }
    }
    Ok(())
}

/// What a signer is shown before signing: the entry without signatures, as JSON, and the SHA-256
/// of its signing bytes (which the drafter hands over outside the tool, to be confirmed).
pub fn summary(entry: &LogEntry) -> (String, Hash32) {
    let mut unsigned = entry.clone();
    unsigned.signatures.clear();
    let json = serde_json::to_string_pretty(&unsigned).unwrap_or_default();
    (
        json,
        crate::log::signing_hash(entry).unwrap_or_else(|| Hash32(String::new())),
    )
}

/// Sign `entry` as `signer` (a member of `members`) and add the signature, kept sorted by signer.
pub fn add_signature(
    entry: &mut LogEntry,
    signer: &dyn Signer,
    members: &[KeySetMember],
) -> Result<(), DraftError> {
    verify_existing(entry, members)?;
    let id = signer.id().to_string();
    let m = members
        .iter()
        .find(|m| m.id == id)
        .ok_or_else(|| DraftError::NotMember(id.clone()))?;
    let member_key = m
        .public_key
        .decode()
        .map_err(|_| DraftError::WrongKey(id.clone()))?;
    if m.alg != signer.alg() || member_key != signer.public_key() {
        return Err(DraftError::WrongKey(id));
    }
    if m.role == pb_formats::releaselog::Role::WatcherOff
        && !matches!(entry.body, EntryBody::OffSwitch { .. })
    {
        return Err(DraftError::WatcherKeyMisuse);
    }
    if entry.signatures.iter().any(|s| s.signer == id) {
        return Err(DraftError::AlreadySigned(id));
    }
    let msg = entry
        .signing_bytes()
        .map_err(|e| DraftError::Parse(e.to_string()))?;
    let sig = sign_checked(signer, m.alg, &member_key, &msg)?;
    entry.signatures.push(EntrySignature {
        signer: id,
        alg: m.alg,
        sig: B64u::encode(&sig),
    });
    entry.signatures.sort_by(|a, b| a.signer.cmp(&b.signer));
    Ok(())
}

/// The bytes uploaded: the entry's canonical JSON.
pub fn bytes(entry: &LogEntry) -> Result<Vec<u8>, DraftError> {
    // Refused (never a panic) when a value is outside canonical JSON, e.g. an integer beyond
    // ±(2^53−1) in a draft passed around between signers.
    canonical_bytes(entry).map_err(|e| DraftError::Parse(format!("not canonicalisable: {e}")))
}

/// SHA-256 of the stored bytes (the next entry's prev_hash; for entry 1, the trust root).
pub fn stored_hash(entry: &LogEntry) -> Result<Hash32, DraftError> {
    Ok(Hash32::of(&bytes(entry)?))
}

pub fn write(path: &Path, entry: &LogEntry) -> Result<(), DraftError> {
    let tmp = path.with_extension("tmp");
    let b = bytes(entry)?;
    std::fs::write(&tmp, b)
        .and_then(|_| std::fs::rename(&tmp, path))
        .map_err(|e| DraftError::Io(format!("{}: {e}", path.display())))
}

pub fn read(path: &Path) -> Result<LogEntry, DraftError> {
    let raw =
        std::fs::read(path).map_err(|e| DraftError::Io(format!("{}: {e}", path.display())))?;
    if raw.len() > pb_releaselog::MAX_OBJECT_BYTES {
        return Err(DraftError::Parse("larger than 1 MiB".into()));
    }
    let e: LogEntry = serde_json::from_slice(&raw).map_err(|e| DraftError::Parse(e.to_string()))?;
    bytes(&e)?;
    Ok(e)
}
