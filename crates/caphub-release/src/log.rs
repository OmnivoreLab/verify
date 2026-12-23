//! The writer's view of the release log, read exactly as every reader reads it: key by key through
//! pb-releaselog's `LogVerifier`. Every candidate entry is dry-run through the same
//! verifier before it is uploaded, so the threshold and kind rules are the readers' own.

use pb_formats::releaselog::{EntryBody, KeySetMember, LogEntry};
use pb_formats::{Hash32, UnixMillis};
use pb_releaselog::{
    entry_key, parse_entry, Alarm, AlarmKind, LogVerifier, Outcome, Pause, StoredEntry,
};

use crate::store::{ObjectStore, StoreError};

#[derive(Debug, thiserror::Error)]
pub enum LogError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the release log is paused (retry): {0}")]
    Paused(Pause),
    #[error("no entry 1 matching the trust root was found")]
    NoGenesis,
}

/// The log as of one read.
pub struct LogView {
    trust_root: Hash32,
    /// The reader's own state, kept so a later read continues where this one ended.
    verifier: LogVerifier,
    /// Every key read, in order, up to and including the end-of-log key.
    stored: Vec<StoredEntry>,
    /// The valid entries, in seq order, with their stored-bytes hash.
    valid: Vec<(LogEntry, Hash32)>,
    /// The S3 key of each valid entry (same order).
    valid_keys: Vec<String>,
    /// Some object (valid or not) was read before the end of the log.
    any_object: bool,
    /// The first key with no versions: where the next upload goes.
    next_key: String,
    alarms: Vec<Alarm>,
    /// How many of `alarms` the end-of-log key raised (dropped when that key is read again).
    end_alarms: usize,
    /// The end-of-log key's alarms, set aside while that key is read again.
    held: Option<(String, Vec<Alarm>)>,
}

impl LogView {
    /// Read the whole log from `store`.
    pub fn read(store: &impl ObjectStore, trust_root: &Hash32) -> Result<Self, LogError> {
        let mut view = LogView {
            trust_root: trust_root.clone(),
            verifier: LogVerifier::new(trust_root.clone()),
            stored: Vec::new(),
            valid: Vec::new(),
            valid_keys: Vec::new(),
            any_object: false,
            next_key: entry_key(1),
            alarms: Vec::new(),
            end_alarms: 0,
            held: None,
        };
        view.read_on(store)?;
        Ok(view)
    }

    /// Read on from where this view ended (the key that was free last time), never from key 1
    /// again: after a 412 the colliding key and everything after it are read, nothing before.
    pub fn read_on(&mut self, store: &impl ObjectStore) -> Result<(), LogError> {
        // The end-of-log key read last time is read again (it may hold an object now). Its alarms
        // are set aside: pb-releaselog raises a delete-marker alarm once per key and count, so they
        // are kept unless the new read raises a fresh one for that key (QA NF1).
        if self.stored.last().is_some_and(|se| se.versions == 0) {
            self.stored.pop();
            let old = self.alarms.split_off(self.alarms.len() - self.end_alarms);
            self.held = Some((self.next_key.clone(), old));
        }
        self.end_alarms = 0;
        // No key cap: nothing anyone writes may block publishing. Every pass reads a new key.
        loop {
            let key = self.verifier.next_key();
            let se = store.entry(&key)?;
            self.any_object |= se.versions > 0;
            let pushed = self.verifier.push(&se).map_err(LogError::Paused)?;
            let mut raised = pushed.alarms.len();
            if let Some((k, old)) = self.held.take() {
                if k == key
                    && !pushed
                        .alarms
                        .iter()
                        .any(|a| matches!(a.kind, AlarmKind::DeleteMarkers { .. }))
                {
                    raised += old.len();
                    self.alarms.extend(old);
                }
            }
            self.alarms.extend(pushed.alarms);
            match pushed.outcome {
                Outcome::Applied => {
                    let bytes = se.bytes.as_ref().expect("an applied object has bytes");
                    let e = parse_entry(bytes).expect("an applied object parses");
                    self.valid.push((e, Hash32::of(bytes)));
                    self.valid_keys.push(key.clone());
                }
                Outcome::Ignored => {}
                Outcome::EndOfLog => {
                    self.stored.push(se);
                    self.next_key = key;
                    self.end_alarms = raised;
                    return Ok(());
                }
            }
            self.stored.push(se);
        }
    }

    /// The whole-log report (pb-releaselog `verify_log`) over exactly the objects this view read:
    /// what the verify side judges, for checks that must match it.
    pub fn report(&self) -> Result<pb_releaselog::LogReport, LogError> {
        pb_releaselog::verify_log(&self.stored, &self.trust_root).map_err(|e| match e {
            pb_releaselog::ReplayError::Paused(p) => LogError::Paused(p),
            pb_releaselog::ReplayError::NoGenesis { .. } => LogError::NoGenesis,
        })
    }

    pub fn trust_root(&self) -> &Hash32 {
        &self.trust_root
    }

    /// The valid entries in seq order.
    pub fn valid(&self) -> &[(LogEntry, Hash32)] {
        &self.valid
    }

    /// (seq, stored-bytes hash) of the last valid entry.
    pub fn head(&self) -> Result<(u64, &Hash32), LogError> {
        self.valid
            .last()
            .map(|(e, h)| (e.seq, h))
            .ok_or(LogError::NoGenesis)
    }

    pub fn log_id(&self) -> Result<&Hash32, LogError> {
        self.valid
            .first()
            .map(|(e, _)| &e.log_id)
            .ok_or(LogError::NoGenesis)
    }

    /// The key set in force: the members of the last valid `key_set` entry, and its set_version.
    pub fn key_set(&self) -> Result<(u64, &[KeySetMember]), LogError> {
        self.valid
            .iter()
            .rev()
            .find_map(|(e, _)| match &e.body {
                EntryBody::KeySet {
                    set_version,
                    members,
                } => Some((*set_version, members.as_slice())),
                _ => None,
            })
            .ok_or(LogError::NoGenesis)
    }

    /// The valid entry with this seq.
    pub fn entry(&self, seq: u64) -> Option<&LogEntry> {
        self.valid
            .iter()
            .find(|(e, _)| e.seq == seq)
            .map(|(e, _)| e)
    }

    /// The S3 key the next upload goes to (the first key with no versions; a marker-only key is
    /// free).
    pub fn next_key(&self) -> &str {
        &self.next_key
    }

    /// The valid entry with the same signing bytes as `entry` (the same content, whoever signed it),
    /// as (seq, key, stored hash). Readers compare content the same way.
    pub fn landed(&self, entry: &LogEntry) -> Option<(u64, &str, &Hash32)> {
        let want = signing_hash(entry)?;
        self.valid
            .iter()
            .zip(&self.valid_keys)
            .find(|((e, _), _)| signing_hash(e).as_ref() == Some(&want))
            .map(|((e, h), k)| (e.seq, k.as_str(), h))
    }

    /// Whether the bucket held any object before the end of the log: an object at an entry key
    /// before the first key with no versions (a marker-only key counts as free).
    /// Objects at stray names or beyond the end are not counted.
    pub fn has_objects(&self) -> bool {
        self.any_object
    }

    /// `entry` is the next entry of THIS log: its log_id, seq and prev_hash name the current head.
    pub fn is_next(&self, entry: &LogEntry) -> Result<bool, LogError> {
        let (seq, head) = self.head()?;
        Ok(&entry.log_id == self.log_id()?
            && entry.seq == seq + 1
            && entry.prev_hash.as_ref() == Some(head))
    }

    /// The entries that leave this view unsettled, as (object key, stored hash), if it is: validly signed by too few
    /// keys to act on, and unreadable here.
    pub fn unsettled(&self) -> Option<Vec<(String, Hash32)>> {
        let bad: Vec<(String, Hash32)> = self
            .verifier
            .unsettled_entries()
            .iter()
            .filter_map(|(_, h)| {
                let a = self
                    .alarms
                    .iter()
                    .find(|a| a.stored_hash.as_ref() == Some(h))?;
                Some((entry_key(a.key), h.clone()))
            })
            .collect();
        (!bad.is_empty()).then_some(bad)
    }

    /// Alarms raised while reading (shown to the operator; they never stop the writer).
    pub fn alarms(&self) -> &[Alarm] {
        &self.alarms
    }

    /// Would `bytes`, stored next at `stored_at`, be the next valid entry? Replays the same
    /// stored objects into a fresh verifier, then pushes the candidate at the end-of-log key.
    /// `Ok` carries the alarms readers raise while APPLYING it (a valid entry that takes no effect,
    /// e.g. an enrolment refused as already_enrolled or key_in_use); `Err` means refused.
    pub fn dry_run(&self, bytes: &[u8], stored_at: UnixMillis) -> Result<Vec<Alarm>, Vec<Alarm>> {
        let mut v = LogVerifier::new(self.trust_root.clone());
        for se in &self.stored[..self.stored.len() - 1] {
            v.push(se).map_err(|_| Vec::new())?;
        }
        push_candidate(&mut v, &self.next_key, bytes, stored_at)
    }
}

fn push_candidate(
    v: &mut LogVerifier,
    key: &str,
    bytes: &[u8],
    stored_at: UnixMillis,
) -> Result<Vec<Alarm>, Vec<Alarm>> {
    let candidate = StoredEntry {
        key: key.to_string(),
        stored_at,
        versions: 1,
        delete_markers: 0,
        bytes: Ok(bytes.to_vec()),
        full_object_checksum: true,
    };
    match v.push(&candidate) {
        Ok(p) if p.outcome == Outcome::Applied => Ok(p.alarms),
        Ok(p) => Err(p.alarms),
        Err(_) => Err(Vec::new()),
    }
}

/// The warning for a candidate readers would APPLY but that takes no effect: the alarms a dry-run
/// returned on success (an enrolment refused as already_enrolled, key_in_use, …
/// is a valid entry that counts in the log, enrols nothing and makes watchers alarm). `None` when the
/// entry takes effect.
pub fn no_effect_warning(applied: &[Alarm]) -> Option<String> {
    if applied.is_empty() {
        return None;
    }
    let parts: Vec<String> = applied
        .iter()
        .map(|a| match &a.kind {
            AlarmKind::EnrolRefused {
                seq,
                server_id,
                reason,
            } => {
                let why = serde_json::to_value(reason)
                    .ok()
                    .and_then(|v| v.get("why").and_then(|w| w.as_str()).map(str::to_owned))
                    .unwrap_or_else(|| format!("{reason:?}"));
                format!(
                    "seq {seq} is a valid entry, but changes nothing for server {server_id}: {why}; readers apply it as a refused enrolment (alarm, nothing enrolled or revoked)"
                )
            }
            _ => format!("readers would alarm on applying it: {a}"),
        })
        .collect();
    Some(parts.join("; "))
}

/// SHA-256 of an entry's signing bytes: what every signer signs (shown to signers to confirm).
pub fn signing_hash(entry: &LogEntry) -> Option<Hash32> {
    entry.signing_bytes().ok().map(|b| Hash32::of(&b))
}

/// How far the local clock may run ahead of S3's: a dry-run assumes the entry is stored this much
/// EARLIER than now, so a 14-day activation never passes locally and then fails in the log.
pub const CLOCK_MARGIN_MS: UnixMillis = 10 * 60 * 1000;

/// Dry-run a genesis candidate: is it a valid entry 1 of a log whose trust root is its own hash?
pub fn dry_run_genesis(bytes: &[u8]) -> Result<Vec<Alarm>, Vec<Alarm>> {
    let mut v = LogVerifier::new(Hash32::of(bytes));
    push_candidate(&mut v, &entry_key(1), bytes, crate::store::now_ms())
}
