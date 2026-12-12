//! Genesis (FORMATS §16, §18.2, §24.2–24.3): entry 1 is a `key_set` with a fresh random `log_id`,
//! signed by 2 of its own managers. Its stored-bytes hash is the trust root, written as 64 lowercase
//! hex characters and a newline to `release/trust-root.sha256` (staging + production) or
//! `release/trust-root.dev.sha256` (log `dev`). The staging + production genesis is a ceremony
//! with the managers, committed through a reviewed merge request with the user's
//! approval.

use std::path::Path;

use pb_formats::releaselog::{EntryBody, KeySetMember, LogEntry, Role};
use pb_formats::{Hash32, UnixMillis, FORMAT_VERSION};
use pb_releaselog::Alarm;

use crate::draft;

#[derive(Debug, thiserror::Error)]
pub enum GenesisError {
    #[error("the genesis key set needs at least one {0:?} member (run_staging and automated off switches depend on it)")]
    MissingRole(Role),
    #[error("the random source failed")]
    Rng,
    #[error("not a valid entry 1: {0}")]
    Invalid(String),
    #[error("{0}")]
    Io(String),
}

/// The unsigned entry 1 for `members`, with a fresh 32-byte random log_id (§24.2).
pub fn draft(members: Vec<KeySetMember>, created_at: UnixMillis) -> Result<LogEntry, GenesisError> {
    for r in [Role::StagingRunner, Role::WatcherOff] {
        if !members.iter().any(|m| m.role == r) {
            return Err(GenesisError::MissingRole(r));
        }
    }
    let mut id = [0u8; 32];
    aws_lc_rs::rand::fill(&mut id).map_err(|_| GenesisError::Rng)?;
    Ok(LogEntry {
        v: FORMAT_VERSION,
        log_id: Hash32(hex::encode(id)),
        seq: 1,
        prev_hash: None,
        created_at,
        body: EntryBody::KeySet {
            set_version: 1,
            members,
        },
        signatures: Vec::new(),
    })
}

/// The members a genesis draft is signed against: its own.
pub fn members(entry: &LogEntry) -> Result<&[KeySetMember], GenesisError> {
    match &entry.body {
        EntryBody::KeySet { members, .. } if entry.seq == 1 => Ok(members),
        _ => Err(GenesisError::Invalid(
            "entry 1 must be a key_set with seq 1".into(),
        )),
    }
}

/// Checks the signed entry 1 exactly as readers will (pb-releaselog), and returns the trust root.
pub fn check(entry: &LogEntry) -> Result<Hash32, GenesisError> {
    members(entry)?;
    let bytes = draft::bytes(entry).map_err(|e| GenesisError::Invalid(e.to_string()))?;
    crate::log::dry_run_genesis(&bytes).map_err(|a| GenesisError::Invalid(describe(&a)))?;
    Ok(Hash32::of(&bytes))
}

/// The trust-root file's content: 64 lowercase hex characters and a newline (§16).
pub fn trust_root_file(root: &Hash32) -> String {
    format!("{}\n", root.0)
}

/// Write the trust-root file (never over an existing one: a new genesis is a new file, reviewed).
pub fn write_trust_root(path: &Path, root: &Hash32) -> Result<(), GenesisError> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, trust_root_file(root).as_bytes()))
        .map_err(|e| GenesisError::Io(format!("{}: {e}", path.display())))
}

pub(crate) fn describe(alarms: &[Alarm]) -> String {
    if alarms.is_empty() {
        return "rejected by the release-log rules".into();
    }
    alarms
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join("; ")
}
