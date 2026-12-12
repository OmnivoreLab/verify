//! Small set checks: the sealed-files listing (W-BOX-2), the ledger's PCR0 allow-list (W-LED-8) and leaf
//! tags reused across epochs (W-LED-13).

use crate::alarm::{Alarm, AlarmId};
use std::collections::{BTreeMap, BTreeSet};

fn alarm(id: AlarmId, subject: impl Into<String>, detail: impl Into<String>) -> Alarm {
    Alarm {
        id,
        subject: subject.into(),
        detail: detail.into(),
        halt: None,
    }
}

/// `box-keys-{n:04}.json` with n ≥ 1 and at most u32 (FORMATS §53.8): exactly `n` zero-padded to at
/// least 4 digits, no other leading zeros, no sign.
pub fn sealed_file_number(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("box-keys-")?.strip_suffix(".json")?;
    if digits.len() < 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u32 = digits.parse().ok()?;
    (n >= 1 && format!("{n:04}") == digits).then_some(n)
}

/// W-BOX-2 over one listing of the sealed bucket: object keys (all versions' keys, deduplicated by the
/// caller or not). Every key must be `sealed/<pcr0>/box-keys-{n:04}.json` with a 96-hex lowercase PCR0,
/// and each PCR0 may hold one file.
pub fn sealed_listing(keys: &[String]) -> Vec<Alarm> {
    let mut out = Vec::new();
    let mut per_pcr0: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for k in keys {
        let parts: Vec<&str> = k.split('/').collect();
        let ok = parts.len() == 3
            && parts[0] == "sealed"
            && parts[1].len() == 96
            && parts[1]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && sealed_file_number(parts[2]).is_some();
        if ok {
            per_pcr0.entry(parts[1]).or_default().insert(parts[2]);
        } else {
            out.push(alarm(
                AlarmId::Box2,
                format!("key {k}"),
                "not sealed/<pcr0>/box-keys-{n:04}.json",
            ));
        }
    }
    for (pcr0, files) in per_pcr0 {
        if files.len() > 1 {
            out.push(alarm(
                AlarmId::Box2,
                format!("pcr0 {pcr0}"),
                format!("{} sealed files: {:?}", files.len(), files),
            ));
        }
    }
    out
}

/// W-LED-8: the list pb-ledger enforces (`GET /v1/box-pcr0-allow`) against the list recomputed from
/// the verified release log (FORMATS §31.4).
pub fn pcr0_allow_list(served: &BTreeSet<String>, recomputed: &BTreeSet<String>) -> Option<Alarm> {
    if served == recomputed {
        return None;
    }
    let extra: Vec<_> = served.difference(recomputed).collect();
    let missing: Vec<_> = recomputed.difference(served).collect();
    Some(alarm(
        AlarmId::Led8,
        "pcr0 allow-list",
        format!("ledger serves extra {extra:?}, lacks {missing:?}"),
    ))
}

/// W-LED-13: a leaf tag in more than one epoch's leaf set. `epochs`: epoch number → its tags.
pub fn leaf_tags_unique(epochs: &BTreeMap<u64, Vec<String>>) -> Vec<Alarm> {
    let mut first: BTreeMap<&str, u64> = BTreeMap::new();
    let mut out = Vec::new();
    for (epoch, tags) in epochs {
        for t in tags.iter().collect::<BTreeSet<_>>() {
            match first.get(t.as_str()) {
                Some(e) if e != epoch => out.push(alarm(
                    AlarmId::Led13,
                    format!("tag {t}"),
                    format!("in epoch {e} and epoch {epoch}"),
                )),
                Some(_) => {}
                None => {
                    first.insert(t.as_str(), *epoch);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_names() {
        assert_eq!(sealed_file_number("box-keys-0001.json"), Some(1));
        assert_eq!(sealed_file_number("box-keys-10000.json"), Some(10000));
        assert_eq!(
            sealed_file_number("box-keys-4294967295.json"),
            Some(u32::MAX)
        );
        for bad in [
            "box-keys-0000.json",
            "box-keys-001.json",
            "box-keys-00001.json",
            "box-keys-+001.json",
            "box-keys-0001.JSON",
            "box-keys-4294967296.json",
            "box-keys-0001.json.tmp",
            "keys-0001.json",
        ] {
            assert_eq!(sealed_file_number(bad), None, "{bad}");
        }
    }

    #[test]
    fn sealed_listing_alarms() {
        let p = "ab".repeat(48);
        let q = "cd".repeat(48);
        let keys = vec![
            format!("sealed/{p}/box-keys-0001.json"),
            format!("sealed/{q}/box-keys-0001.json"),
            format!("sealed/{q}/box-keys-0002.json"),
            format!("sealed/{p}/readme.txt"),
            format!("sealed/{}/box-keys-0001.json", "AB".repeat(48)),
            "sealed/box-keys-0001.json".to_string(),
        ];
        let subjects: Vec<_> = sealed_listing(&keys)
            .into_iter()
            .map(|a| a.subject)
            .collect();
        assert_eq!(subjects.len(), 4);
        assert!(subjects.contains(&format!("pcr0 {q}")));
        assert!(subjects.contains(&format!("key sealed/{p}/readme.txt")));
        assert!(sealed_listing(&[format!("sealed/{p}/box-keys-0001.json")]).is_empty());
    }

    #[test]
    fn allow_list_diff() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<BTreeSet<_>>();
        assert!(pcr0_allow_list(&s(&["a", "b"]), &s(&["b", "a"])).is_none());
        let a = pcr0_allow_list(&s(&["a", "x"]), &s(&["a", "b"])).unwrap();
        assert!(
            a.detail.contains("\"x\"") && a.detail.contains("\"b\""),
            "{}",
            a.detail
        );
    }

    #[test]
    fn leaf_tags() {
        let e = BTreeMap::from([
            (1, vec!["t1".to_string(), "t2".into(), "t2".into()]),
            (2, vec!["t3".to_string()]),
            (3, vec!["t1".to_string(), "t4".into()]),
        ]);
        let a = leaf_tags_unique(&e);
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].id, a[0].subject.as_str()), (AlarmId::Led13, "tag t1"));
    }
}
