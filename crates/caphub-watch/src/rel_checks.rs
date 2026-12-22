//! Release-log alarms (ALARMS.md W-REL-1..5), from pb-releaselog.
//!
//! pb-releaselog reads the log and turns every object that takes no effect into an alarm with a typed
//! reason. The watcher only maps each one to its W-REL id. It reads
//! alarms per key, from each `push` (`Pushed.alarms`); the report keeps only the most recent ones.
//! Keys that are not entries, and entries after the end of the log, are alarms too.

use crate::alarm::{Alarm, AlarmId};
use pb_formats::integration::Integration;
use pb_formats::releaselog::EntryBody;
use pb_formats::{Hash32, UnixMillis};
use pb_releaselog::{
    key_number, parse_entry, Alarm as LogAlarm, AlarmKind, Invalid, LogReport, LogVerifier,
    Outcome, Pause, StoredEntry,
};
use std::collections::BTreeMap;

/// The W-REL id for one pb-releaselog alarm.
pub fn rel_id(kind: &AlarmKind) -> AlarmId {
    match kind {
        AlarmKind::Equivocation { .. } => AlarmId::Rel4,
        // a fork signed by one key (a 1-signer kind) is an ordinary alarm, grouped per key.
        AlarmKind::SingleSignerFork { .. } => AlarmId::Rel1,
        AlarmKind::DeleteMarkers { .. } | AlarmKind::ExtraVersions { .. } => AlarmId::Rel3,
        // a signed entry refused on content maps by its reason, like an ignored one (the
        // first occurrence is the signers' act; verify exits 3 for it, 5 for replays).
        AlarmKind::Ignored { reason } | AlarmKind::SignedRefused { reason, .. } => match reason {
            Invalid::TooEarly { .. } => AlarmId::Rel2,
            // A gap or duplicate number, or a bad, unknown, repeated or insufficient signature.
            Invalid::SeqNotNext { .. }
            | Invalid::PrevHashMismatch
            | Invalid::UnknownSigner { .. }
            | Invalid::RepeatedSigner { .. }
            | Invalid::BadSignature { .. }
            | Invalid::Threshold { .. }
            | Invalid::WatcherKeyMisuse => AlarmId::Rel1,
            // Objects that are not entries of this log at all.
            Invalid::BeforeGenesis
            | Invalid::BadGenesis { .. }
            | Invalid::Unparseable { .. }
            | Invalid::NonCanonical
            | Invalid::TooLarge
            | Invalid::MissingChecksum
            | Invalid::UnknownVersion { .. }
            | Invalid::ForeignLog => AlarmId::Rel3,
            // Well-formed entries that break a rule of their kind.
            Invalid::NoSuchRelease { .. }
            | Invalid::StagingMissing { .. }
            | Invalid::FastLaneNoReason
            | Invalid::BadPcrs
            | Invalid::Pcr0Mismatch
            | Invalid::BadScope
            | Invalid::BadKeySet { .. }
            | Invalid::BadIntegration { .. }
            | Invalid::NoSuchIntegration { .. }
            | Invalid::OlderIntegration { .. }
            | Invalid::BadVoidEntry { .. }
            // box_config_sha256 / box_main malformed, split, or on a non-box release.
            | Invalid::BadReleaseBoxFields
            // a box release past the log's ceiling without box_config_sha256 / box_main.
            | Invalid::BoxFieldsMissing { .. }
            // box_main lists the dev-only dev-log feature on a non-dev-only log.
            | Invalid::DevLogOffCapdev => AlarmId::Rel5,
            // A dev_passed that takes no effect, by reason (one id each).
            Invalid::DevNotAllGreen { .. } => AlarmId::Rel6,
            Invalid::BadDevPassed { .. } => AlarmId::Rel7,
        },
        AlarmKind::UnreadableSigned { .. } => AlarmId::Rel9,
        // A kind this watcher doesn't know (e.g. from a newer pb-releaselog) is never dropped: a
        // plain W-REL-1 until it is mapped (SignedRefused is mapped above, by reason).
        #[allow(unreachable_patterns)]
        _ => AlarmId::Rel1,
    }
}

/// One pb-releaselog alarm as a watcher alarm.
pub fn from_log_alarm(a: &LogAlarm) -> Alarm {
    Alarm {
        id: rel_id(&a.kind),
        subject: match &a.kind {
            // Grouped per signing key: one subject per key, whatever key it hit.
            AlarmKind::SingleSignerFork { key_id, .. } => {
                format!("release-log signing key {}", key_id.0)
            }
            _ => format!("release-log key {}", a.key),
        },
        detail: a.to_string(),
        halt: None,
    }
}

/// Everything the log itself is to blame for: the reader's own alarms, stray keys under `entries/` and entry keys after the end of the log (a key
/// missing in the middle hides everything after it).
pub fn from_report(r: &LogReport) -> Vec<Alarm> {
    let mut out: Vec<Alarm> = r.alarms.iter().map(from_log_alarm).collect();
    for k in &r.stray_keys {
        out.push(Alarm {
            id: AlarmId::Rel3,
            subject: format!("release-log object {k}"),
            detail: "not an entry key".into(),
            halt: None,
        });
    }
    if !r.beyond_end.is_empty() {
        out.push(Alarm {
            id: AlarmId::Rel1,
            subject: "release log".into(),
            detail: format!(
                "gap: {} entry key(s) after the end of the log, first {}",
                r.beyond_end.len(),
                r.beyond_end[0]
            ),
            halt: None,
        });
    }
    out
}

/// A published integration that no activation has named yet. It changes nothing until then, so it is no alarm, but
/// people can object to it only while they can see it.
#[derive(Debug, Clone, PartialEq)]
pub struct WaitingIntegration {
    pub seq: u64,
    /// When readers could first see the entry: its 14 days count from here.
    pub visible_at: UnixMillis,
    pub staging_passed: bool,
    pub integration: Box<Integration>,
}

/// The integrations waiting for activation, oldest first, in the log that `entries` holds.
pub fn waiting_integrations(
    entries: &[StoredEntry],
    trust_root: &Hash32,
) -> Result<Vec<WaitingIntegration>, Pause> {
    let by_key: BTreeMap<u64, &StoredEntry> = entries
        .iter()
        .filter_map(|e| Some((key_number(&e.key)?, e)))
        .collect();
    let mut log = LogVerifier::new(trust_root.clone());
    let mut waiting: BTreeMap<u64, WaitingIntegration> = BTreeMap::new();
    let mut visible_at = UnixMillis::MIN;
    for k in 1u64.. {
        let Some(stored) = by_key.get(&k).copied().filter(|e| e.versions > 0) else {
            break;
        };
        visible_at = visible_at.max(stored.stored_at);
        if log.push(stored)?.outcome != Outcome::Applied {
            continue;
        }
        let bytes = stored.bytes.as_ref().expect("an applied object has bytes");
        let entry = parse_entry(bytes).expect("an applied object parses");
        match entry.body {
            EntryBody::Integration { integration } => {
                waiting.insert(
                    entry.seq,
                    WaitingIntegration {
                        seq: entry.seq,
                        visible_at,
                        staging_passed: false,
                        integration,
                    },
                );
            }
            EntryBody::StagingPassed { release_seq, .. } => {
                if let Some(w) = waiting.get_mut(&release_seq) {
                    w.staging_passed = true;
                }
            }
            EntryBody::IntegrationActivation {
                integration_seq, ..
            } => {
                waiting.remove(&integration_seq);
            }
            _ => {}
        }
    }
    Ok(waiting.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ignored(reason: Invalid) -> AlarmKind {
        AlarmKind::Ignored { reason }
    }

    #[test]
    fn mapping() {
        let cases = [
            (AlarmKind::Equivocation { seq: 3, what: "x" }, AlarmId::Rel4),
            (AlarmKind::DeleteMarkers { count: 1 }, AlarmId::Rel3),
            (AlarmKind::ExtraVersions { count: 2 }, AlarmId::Rel3),
            (
                AlarmKind::UnreadableSigned {
                    seq: 4,
                    reason: Invalid::NonCanonical,
                },
                AlarmId::Rel9,
            ),
            (ignored(Invalid::TooEarly { elapsed_ms: 1 }), AlarmId::Rel2),
            (
                ignored(Invalid::SeqNotNext {
                    found: 5,
                    expected: 4,
                }),
                AlarmId::Rel1,
            ),
            (
                ignored(Invalid::BadSignature {
                    signer: "e1".into(),
                }),
                AlarmId::Rel1,
            ),
            (
                ignored(Invalid::Threshold { rule: "2 of 3" }),
                AlarmId::Rel1,
            ),
            (ignored(Invalid::NonCanonical), AlarmId::Rel3),
            (ignored(Invalid::MissingChecksum), AlarmId::Rel3),
            (ignored(Invalid::ForeignLog), AlarmId::Rel3),
            (
                ignored(Invalid::NoSuchRelease { release_seq: 9 }),
                AlarmId::Rel5,
            ),
            (ignored(Invalid::Pcr0Mismatch), AlarmId::Rel5),
            (ignored(Invalid::BadScope), AlarmId::Rel5),
            (
                ignored(Invalid::BadIntegration { reason: "x".into() }),
                AlarmId::Rel5,
            ),
            (
                ignored(Invalid::NoSuchIntegration { integration_seq: 9 }),
                AlarmId::Rel5,
            ),
            (
                ignored(Invalid::BadVoidEntry { reason: "x" }),
                AlarmId::Rel5,
            ),
            (
                ignored(Invalid::DevNotAllGreen {
                    passed: 9,
                    failed: 0,
                    skipped: 1,
                    not_run: 0,
                }),
                AlarmId::Rel6,
            ),
            (
                ignored(Invalid::BadDevPassed { reason: "x" }),
                AlarmId::Rel7,
            ),
            (ignored(Invalid::PrevHashMismatch), AlarmId::Rel1),
            (
                AlarmKind::SingleSignerFork {
                    seq: 4,
                    what: "x",
                    signer: "w".into(),
                    key_id: pb_formats::Hash32("ab".repeat(32)),
                },
                AlarmId::Rel1,
            ),
            (ignored(Invalid::TooLarge), AlarmId::Rel3),
            (
                ignored(Invalid::Unparseable { msg: "x".into() }),
                AlarmId::Rel3,
            ),
            (ignored(Invalid::UnknownVersion { v: 9 }), AlarmId::Rel3),
        ];
        for (kind, want) in cases {
            assert_eq!(rel_id(&kind), want, "{kind:?}");
        }
        let a = from_log_alarm(&LogAlarm {
            key: 7,
            stored_hash: None,
            kind: AlarmKind::Equivocation {
                seq: 7,
                what: "other content",
            },
        });
        assert_eq!(
            (a.id, a.subject.as_str()),
            (AlarmId::Rel4, "release-log key 7")
        );
        assert!(a.detail.contains("EQUIVOCATION"));
    }

    // Test review: from_report maps stray keys to W-REL-3 and keys past the end to one W-REL-1.
    #[test]
    fn from_report_maps_stray_and_beyond_end() {
        let h = pb_formats::Hash32("00".repeat(32));
        let mut r = LogReport {
            log_id: h.clone(),
            head_seq: 1,
            head_hash: h,
            keys_read: 3,
            key_set_version: 1,
            activations: vec![],
            switched_off: vec![],
            alarms: vec![],
            alarms_total: 0,
            equivocations_total: 0,
            stray_keys: vec!["entries/junk".into()],
            beyond_end: vec![],
            fresh: true,
            releases: Default::default(),
            dev_passed: vec![],
            dev_runner_since: None,
            last_off_all: None,
            last_off_box_version: Default::default(),
            box_versions_off: Default::default(),
            box_version_periods: Default::default(),
            first_equivocation: None,
            single_signer_forks: Default::default(),
            signed_refused_first: 0,
            enrolled_servers: Default::default(),
            break_glass: vec![],
            break_glass_total: 0,
            integrations: Default::default(),
        };
        let a = from_report(&r);
        assert_eq!(a.len(), 1);
        assert_eq!(
            (a[0].id, a[0].subject.as_str()),
            (AlarmId::Rel3, "release-log object entries/junk")
        );
        r.stray_keys.clear();
        r.beyond_end = vec![
            "entries/000000000005.json".into(),
            "entries/000000000006.json".into(),
        ];
        let a = from_report(&r);
        assert_eq!(a.len(), 1);
        assert!(
            a[0].id == AlarmId::Rel1 && a[0].detail.contains("gap: 2"),
            "{a:?}"
        );
        r.beyond_end.clear();
        assert!(from_report(&r).is_empty());
    }
}

#[cfg(test)]
mod signed_refused_tests {
    use super::*;

    #[test]
    fn signed_refused_maps_by_reason_first_or_replay() {
        for first in [true, false] {
            let k = |reason| AlarmKind::SignedRefused {
                reason,
                signing_hash: pb_formats::Hash32("00".repeat(32)),
                first,
            };
            assert_eq!(rel_id(&k(Invalid::Pcr0Mismatch)), AlarmId::Rel5);
            // a malformed or misplaced box_config_sha256 / box_main.
            assert_eq!(rel_id(&k(Invalid::BadReleaseBoxFields)), AlarmId::Rel5);
            assert_eq!(
                rel_id(&k(Invalid::TooEarly { elapsed_ms: 1 })),
                AlarmId::Rel2
            );
            assert_eq!(rel_id(&k(Invalid::WatcherKeyMisuse)), AlarmId::Rel1);
        }
    }
}
