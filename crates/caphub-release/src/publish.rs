//! Uploading a signed entry (FORMATS §24.5–24.6, §69.5).
//!
//! 1. Read the log. If a valid entry with the same signing bytes is already in it (the same
//!    content, whoever's signatures it carries), it is done: never published twice. If its seq /
//!    prev_hash no longer name the head, another valid entry landed first: the signers re-sign a
//!    rebased draft (seq and prev_hash are inside the signed bytes).
//! 2. Dry-run it through pb-releaselog: only an entry every reader would apply is uploaded.
//! 3. PUT the same bytes at the first free key with `If-None-Match` and the SHA-256 checksum.
//! 4. On 412, read on from the colliding key (never from key 1 again) and go back to 1. There is
//!    no retry cap: junk at the next free key only moves the free key on, so nothing anyone writes
//!    can block an entry, not even an emergency off switch (§69.5).

use pb_formats::releaselog::{EntryBody, LogEntry};
use pb_formats::Hash32;

use crate::draft::{self, DraftError};
use crate::genesis::describe;
use crate::log::{LogError, LogView, CLOCK_MARGIN_MS};
use crate::store::{now_ms, ObjectStore, Put, StoreError};

#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    #[error(transparent)]
    Log(#[from] LogError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Draft(#[from] DraftError),
    #[error("readers would not apply this entry: {0}")]
    Invalid(String),
    #[error("{key} answered 412 but the listing shows nothing there; retry later")]
    Inconsistent { key: String },
    #[error("the entry was uploaded at {key} but readers do not apply it there: {why}")]
    NotApplied { key: String, why: String },
    #[error("a key_set drafted against an older key set must be drafted again, not rebased")]
    KeySetStale,
}

#[derive(Debug)]
pub enum Published {
    /// The entry (this content) is the valid entry `seq`, stored at `key`.
    Landed {
        key: String,
        seq: u64,
        stored_hash: Hash32,
    },
    /// Another valid entry landed first: collect signatures again on `draft`.
    ResignNeeded { draft: Box<LogEntry> },
}

/// Publish a signed `entry` to the log whose trust root is `trust_root`.
pub fn publish(
    store: &impl ObjectStore,
    trust_root: &Hash32,
    entry: &LogEntry,
) -> Result<Published, PublishError> {
    let bytes = draft::bytes(entry)?;
    let hash = Hash32::of(&bytes);
    let genesis = entry.seq == 1 && hash == *trust_root;
    let mut view = LogView::read(store, trust_root)?;
    loop {
        if let Some((seq, key, stored_hash)) = view.landed(entry) {
            return Ok(Published::Landed {
                key: key.to_string(),
                seq,
                stored_hash: stored_hash.clone(),
            });
        }
        if genesis {
            // Entry 1 goes into an empty bucket only: never after another log's objects.
            if view.has_objects() {
                return Err(PublishError::Invalid(
                    "the bucket already holds objects; entry 1 goes into an empty log bucket"
                        .into(),
                ));
            }
            crate::log::dry_run_genesis(&bytes).map_err(|a| PublishError::Invalid(describe(&a)))?;
        } else {
            if !view.is_next(entry)? {
                if matches!(entry.body, EntryBody::KeySet { .. }) {
                    return Err(PublishError::KeySetStale);
                }
                return Ok(Published::ResignNeeded {
                    draft: Box::new(draft::rebase(&view, entry)?),
                });
            }
            view.dry_run(&bytes, now_ms() - CLOCK_MARGIN_MS)
                .map_err(|a| PublishError::Invalid(describe(&a)))?;
        }
        let key = view.next_key().to_string();
        match store.put_if_absent(&key, &bytes)? {
            Put::Exists => {
                // Read on from the colliding key: it now holds an object, so the free key moves.
                view.read_on(store)?;
                if view.next_key() == key {
                    return Err(PublishError::Inconsistent { key });
                }
            }
            Put::Created => {
                view.read_on(store)?;
                return match view.landed(entry) {
                    Some((seq, key, stored_hash)) => Ok(Published::Landed {
                        key: key.to_string(),
                        seq,
                        stored_hash: stored_hash.clone(),
                    }),
                    None => Err(PublishError::NotApplied {
                        key,
                        why: describe(view.alarms()),
                    }),
                };
            }
        }
    }
}
