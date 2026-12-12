//! Box-record stream checks (ALARMS.md W-LED-1..7; FORMATS §14, §19.8, §30.3, §32.1, §48).
//!
//! Input: every `box.record` the watcher can read, from **all** streams (a box's `seq` runs across
//! streams, so gaps can only be judged over the union, §49), in **ledger arrival order** (§19.8 and §48
//! judge by arrival, never by box time). Records are reduced to the fields these checks use.

use crate::alarm::{Alarm, AlarmId};
use std::collections::{BTreeMap, BTreeSet};

/// What a record says, as far as these checks care.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// `Startup` (§30).
    Startup {
        prev_boot_id: Option<String>,
        prev_last_seq: Option<u64>,
        prev_verified: bool,
    },
    /// A chain head: `StatementAccepted.head`, where `content` = `statement_hash`, or `EnforcingVersion`
    /// (chain `rulebook`, id = tenant, seq = version, content = `rulebook_hash`).
    Head {
        chain: String,
        id: String,
        seq: u64,
        content: String,
    },
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRec {
    /// The ledger's arrival position (global across streams; smaller arrived first).
    pub arrival: u64,
    pub stream: String,
    pub boot_id: String,
    pub seq: u64,
    pub at_ms: i64,
    /// The record's hash: the ledger de-duplicates identical records by it.
    pub record_hash: String,
    pub kind: Kind,
}

fn alarm(id: AlarmId, subject: String, detail: String) -> Alarm {
    Alarm {
        id,
        subject,
        detail,
        halt: None,
    }
}

/// The highest `n` such that seqs 1..=n are all present.
fn contiguous(seqs: &BTreeSet<u64>) -> u64 {
    let mut n = 0;
    while seqs.contains(&(n + 1)) {
        n += 1;
    }
    n
}

/// Run W-LED-1..7 over records in arrival order (the input is sorted by `arrival` here).
pub fn check(records: &[StreamRec]) -> Vec<Alarm> {
    // One box record lands in each of its streams as separate ledger records with the same
    // `record_hash` and increasing arrivals: keep the earliest copy, so order is judged once per record.
    let mut first: BTreeMap<&str, &StreamRec> = BTreeMap::new();
    for r in records {
        let e = first.entry(r.record_hash.as_str()).or_insert(r);
        if r.arrival < e.arrival {
            *e = r;
        }
    }
    let mut recs: Vec<&StreamRec> = first.into_values().collect();
    recs.sort_by_key(|r| r.arrival);
    let mut out = Vec::new();

    // W-LED-1: per boot, seqs 1..n without gaps; a repeat is the same seq with a different record.
    let mut by_boot: BTreeMap<&str, BTreeMap<u64, BTreeSet<&str>>> = BTreeMap::new();
    for r in &recs {
        by_boot
            .entry(r.boot_id.as_str())
            .or_default()
            .entry(r.seq)
            .or_default()
            .insert(r.record_hash.as_str());
    }
    for (boot, seqs) in &by_boot {
        for (seq, hashes) in seqs {
            if hashes.len() > 1 {
                out.push(alarm(
                    AlarmId::Led1,
                    format!("boot {boot} seq {seq}"),
                    format!("{} different records share one seq", hashes.len()),
                ));
            }
        }
        let max = *seqs.keys().next_back().unwrap_or(&0);
        let missing: Vec<u64> = (1..=max)
            .filter(|s| !seqs.contains_key(s))
            .take(10)
            .collect();
        if !missing.is_empty() {
            out.push(alarm(
                AlarmId::Led1,
                format!("boot {boot}"),
                format!(
                    "seq gap below {max}: missing {missing:?}{}",
                    if missing.len() == 10 {
                        " (first 10)"
                    } else {
                        ""
                    }
                ),
            ));
        }
    }

    // W-LED-2 / W-LED-4: chain heads in arrival order.
    let mut max_head: BTreeMap<(&str, &str), u64> = BTreeMap::new();
    let mut content: BTreeMap<(&str, &str, u64), &str> = BTreeMap::new();
    for r in &recs {
        if let Kind::Head {
            chain,
            id,
            seq,
            content: c,
        } = &r.kind
        {
            let key = (chain.as_str(), id.as_str());
            if let Some(&m) = max_head.get(&key) {
                if *seq < m {
                    out.push(alarm(
                        AlarmId::Led2,
                        format!("{chain} {id}"),
                        format!(
                            "head seq {seq} arrived after seq {m} (boot {} seq {})",
                            r.boot_id, r.seq
                        ),
                    ));
                }
            }
            let e = max_head.entry(key).or_insert(*seq);
            *e = (*e).max(*seq);
            match content.get(&(chain.as_str(), id.as_str(), *seq)) {
                Some(prev) if *prev != c.as_str() => out.push(alarm(
                    AlarmId::Led4,
                    format!("{chain} {id} seq {seq}"),
                    format!("two records name this head with different content ({prev} vs {c})"),
                )),
                Some(_) => {}
                None => {
                    content.insert((chain.as_str(), id.as_str(), *seq), c.as_str());
                }
            }
        }
    }

    // Boots in order of their first arrival.
    let mut boot_order: Vec<&str> = Vec::new();
    let mut first_arrival: BTreeMap<&str, u64> = BTreeMap::new();
    for r in &recs {
        if !first_arrival.contains_key(r.boot_id.as_str()) {
            first_arrival.insert(r.boot_id.as_str(), r.arrival);
            boot_order.push(r.boot_id.as_str());
        }
    }

    // W-LED-3: a record of an earlier boot arriving after a later boot started (two boxes at once).
    let mut overlaps = BTreeSet::new();
    for r in &recs {
        let pos = boot_order.iter().position(|b| *b == r.boot_id).unwrap_or(0);
        for later in &boot_order[pos + 1..] {
            if first_arrival[later] < r.arrival && overlaps.insert((r.boot_id.as_str(), *later)) {
                out.push(alarm(
                    AlarmId::Led3,
                    format!("boot {} / boot {later}", r.boot_id),
                    format!(
                        "boot {} wrote seq {} after boot {later} had started",
                        r.boot_id, r.seq
                    ),
                ));
            }
        }
    }

    // W-LED-5..7: each Startup against the stream as it stood when the boot started.
    for (i, boot) in boot_order.iter().enumerate() {
        let start = recs
            .iter()
            .find(|r| r.boot_id == *boot && matches!(r.kind, Kind::Startup { .. }));
        let Some(start) = start else { continue };
        let Kind::Startup {
            prev_boot_id,
            prev_last_seq,
            prev_verified,
        } = &start.kind
        else {
            continue;
        };
        if !prev_verified {
            out.push(alarm(
                AlarmId::Led5,
                format!("boot {boot}"),
                "Startup has prev_verified = false".into(),
            ));
        }
        let prev = i.checked_sub(1).map(|j| boot_order[j]);
        match (prev, prev_boot_id.as_deref()) {
            (Some(p), None) => out.push(alarm(
                AlarmId::Led6,
                format!("boot {boot}"),
                format!("box-boots/latest was 404 at start, but boot {p} came before"),
            )),
            (None, _) => {} // the deployment's first boot the watcher sees
            (Some(p), Some(claimed)) => {
                let seen: BTreeSet<u64> = recs
                    .iter()
                    .filter(|r| r.boot_id == p && r.arrival < start.arrival)
                    .map(|r| r.seq)
                    .collect();
                let actual = contiguous(&seen);
                if claimed != p || *prev_last_seq != Some(actual) {
                    out.push(alarm(
                        AlarmId::Led7,
                        format!("boot {boot}"),
                        format!(
                            "Startup names previous boot {claimed} seq {prev_last_seq:?}; the stream had boot {p} contiguous to seq {actual}"
                        ),
                    ));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(arrival: u64, boot: &str, seq: u64, kind: Kind) -> StreamRec {
        StreamRec {
            arrival,
            stream: "s".into(),
            boot_id: boot.into(),
            seq,
            at_ms: 0,
            record_hash: format!("{boot}-{seq}"),
            kind,
        }
    }

    fn startup(prev: Option<&str>, last: Option<u64>, verified: bool) -> Kind {
        Kind::Startup {
            prev_boot_id: prev.map(Into::into),
            prev_last_seq: last,
            prev_verified: verified,
        }
    }

    fn head(chain: &str, id: &str, seq: u64, c: &str) -> Kind {
        Kind::Head {
            chain: chain.into(),
            id: id.into(),
            seq,
            content: c.into(),
        }
    }

    fn ids(a: &[Alarm]) -> Vec<(AlarmId, String)> {
        a.iter().map(|a| (a.id, a.subject.clone())).collect()
    }

    // Two clean boots, the second naming the first correctly: no alarms.
    #[test]
    fn clean_history() {
        let recs = [
            rec(1, "b1", 1, startup(None, None, true)),
            rec(2, "b1", 2, Kind::Other),
            rec(3, "b1", 3, head("identity", "i1", 1, "h1")),
            rec(4, "b2", 1, startup(Some("b1"), Some(3), true)),
            rec(5, "b2", 2, head("identity", "i1", 2, "h2")),
        ];
        assert_eq!(check(&recs), vec![]);
    }

    // W-LED-1: a gap and a conflicting repeat; an identical repeat (ledger dedupe) is fine.
    #[test]
    fn seq_gaps_and_repeats() {
        let mut dup = rec(4, "b1", 2, Kind::Other);
        dup.record_hash = "different".into();
        let same = rec(5, "b1", 1, startup(None, None, true));
        let recs = [
            rec(1, "b1", 1, startup(None, None, true)),
            rec(2, "b1", 2, Kind::Other),
            rec(3, "b1", 4, Kind::Other),
            dup,
            same,
        ];
        assert_eq!(
            ids(&check(&recs)),
            [
                (AlarmId::Led1, "boot b1 seq 2".into()),
                (AlarmId::Led1, "boot b1".into())
            ]
        );
    }

    // W-LED-2 and W-LED-4: a lower head after a higher one; the same head with other content.
    #[test]
    fn heads() {
        let recs = [
            rec(1, "b1", 1, startup(None, None, true)),
            rec(2, "b1", 2, head("key", "k", 5, "a")),
            rec(3, "b1", 3, head("key", "k", 4, "b")),
            rec(4, "b1", 4, head("key", "k", 5, "c")),
            rec(5, "b1", 5, head("key", "k", 5, "a")),
        ];
        assert_eq!(
            ids(&check(&recs)),
            [
                (AlarmId::Led2, "key k".into()),
                (AlarmId::Led4, "key k seq 5".into())
            ]
        );
    }

    // W-LED-3: the old boot keeps writing after the new one started.
    #[test]
    fn boot_overlap() {
        let recs = [
            rec(1, "b1", 1, startup(None, None, true)),
            rec(2, "b2", 1, startup(Some("b1"), Some(1), true)),
            rec(3, "b1", 2, Kind::Other),
        ];
        assert_eq!(
            ids(&check(&recs)),
            [(AlarmId::Led3, "boot b1 / boot b2".into())]
        );
    }

    // W-LED-5..7: prev_verified false, a 404 after the first boot, and wrong previous-boot claims.
    #[test]
    fn boot_chain() {
        let base = [
            rec(1, "b1", 1, startup(None, None, true)),
            rec(2, "b1", 2, Kind::Other),
        ];
        let run = |k: Kind| {
            let mut v = base.to_vec();
            v.push(rec(3, "b2", 1, k));
            ids(&check(&v))
        };
        assert_eq!(
            run(startup(Some("b1"), Some(2), false)),
            [(AlarmId::Led5, "boot b2".into())]
        );
        assert_eq!(
            run(startup(None, None, false)),
            [
                (AlarmId::Led5, "boot b2".into()),
                (AlarmId::Led6, "boot b2".into())
            ]
        );
        assert_eq!(
            run(startup(Some("b0"), Some(2), true)),
            [(AlarmId::Led7, "boot b2".into())]
        );
        assert_eq!(
            run(startup(Some("b1"), Some(1), true)),
            [(AlarmId::Led7, "boot b2".into())]
        );
        // The first boot the watcher sees may name nothing, or anything.
        assert_eq!(
            ids(&check(&[rec(1, "b1", 1, startup(None, None, true))])),
            vec![]
        );
    }

    // A record's copies in other streams (same record_hash, later arrivals) are one record: an old
    // boot's copy landing after a new boot started is not an overlap.
    #[test]
    fn copies_across_streams_count_once() {
        let mut copy = rec(4, "b1", 2, Kind::Other);
        copy.stream = "tenant".into();
        let recs = [
            rec(1, "b1", 1, startup(None, None, true)),
            rec(2, "b1", 2, Kind::Other),
            rec(3, "b2", 1, startup(Some("b1"), Some(2), true)),
            copy,
        ];
        assert_eq!(ids(&check(&recs)), vec![]);
    }

    // Arrival order, not input order, decides.
    #[test]
    fn sorted_by_arrival() {
        let recs = [
            rec(3, "b1", 2, head("rulebook", "t", 1, "x")),
            rec(1, "b1", 1, startup(None, None, true)),
            rec(2, "b1", 3, head("rulebook", "t", 2, "y")),
        ];
        assert_eq!(ids(&check(&recs)), [(AlarmId::Led2, "rulebook t".into())]);
    }
}
