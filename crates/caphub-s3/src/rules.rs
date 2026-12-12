//! The shared, network-free rules for turning the release-log bucket's listing and objects into
//! pb-releaselog `StoredEntry` values (FORMATS §24.4–24.5, §34.1, §35.1, §69.3–69.4). The local
//! mirror (caphub-verify) and the live S3 reader both go through them, so they cannot drift.
//!
//! - Only keys exactly `entries/<12 digits>.json` are considered; every other key is ignored,
//!   with no error and no `StoredEntry` (§67.3, §69.3). So no key name can stop a reader or reach
//!   a file path.
//! - Rows come in S3's ListObjectVersions order: keys together, each key's versions newest first.
//!   A mirror keeps that order and never re-sorts. The OLDEST version is the key's LAST version
//!   row (§69.4); delete markers are counted, never read. A key's rows not listed together is a
//!   transient inconsistency (`ListingOrder`). A key with only markers has `versions == 0` and
//!   `stored_at == 0`.
//! - An object counts as having a full-object checksum only if `x-amz-checksum-type: FULL_OBJECT`
//!   is present and `x-amz-checksum-sha256` matches the bytes (§69.4). Anything else (no checksum,
//!   no type, a composite, another algorithm) is a deterministic no-op
//!   (`full_object_checksum = false`). A mismatch, or a failed fetch, is a transient pause
//!   (`bytes: Err`). Objects are read up to 1 MiB + 1 byte; larger is a no-op (§18.5).

use std::collections::BTreeMap;

use base64::Engine;
use pb_formats::UnixMillis;
use pb_releaselog::StoredEntry;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Most bytes ever read of one object: anything larger is a no-op anyway (§18.5).
pub const READ_CAP: usize = pb_releaselog::MAX_OBJECT_BYTES + 1;

/// One row of S3's version listing (also the local mirror's `index.json` row).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexRow {
    pub key: String,
    /// LastModified, Unix ms.
    pub stored_at: UnixMillis,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_delete_marker: bool,
    /// S3 VersionId; required when a key has more than one version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    /// `x-amz-checksum-sha256` (standard base64 of SHA-256 of the bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_sha256: Option<String>,
    /// S3 ChecksumType: `FULL_OBJECT` or `COMPOSITE` (multipart). Absent = no full-object
    /// checksum (§69.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum RulesError {
    /// Kept for callers matching on it; odd keys are now ignored, never an error (§69.3).
    #[error("a listing row names a key outside entries/: {0}")]
    BadKey(String),
    #[error("a listing row carries an unsafe version id")]
    BadVersionId,
    #[error("the listing is not in S3 order (a key's versions not together, or a mirror listing versions oldest-first); retry a live read, rebuild an old-format mirror")]
    ListingOrder,
}

/// Exactly `entries/<12 digits>.json` (§67.3, §69.3): the only keys any reader considers.
pub fn is_entry_key(key: &str) -> bool {
    key.strip_prefix("entries/")
        .and_then(|k| k.strip_suffix(".json"))
        .is_some_and(|n| n.len() == 12 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Exactly `attestations/<96 lowercase hex>.json` (FORMATS §71.95): an archived box attestation.
pub fn is_attestation_key(key: &str) -> bool {
    key.strip_prefix("attestations/")
        .and_then(|k| k.strip_suffix(".json"))
        .is_some_and(|p| p.len() == 96 && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Former name of [`is_entry_key`].
pub fn safe_key(key: &str) -> bool {
    is_entry_key(key)
}

/// A version id safe to use as a mirror file name (`versions/<id>`).
pub fn safe_version_id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 1024
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && v != "."
        && v != ".."
}

/// Per key: the versions (oldest first) and the number of delete markers.
#[derive(Default, Debug, Clone, PartialEq)]
pub struct KeyListing {
    pub versions: Vec<IndexRow>,
    pub delete_markers: u32,
}

/// Groups rows in S3's listing order (§69.4): rows of keys other than `entries/<12 digits>.json`
/// are ignored; each key's rows must be together; the last version row of a key is its oldest.
fn group(rows: Vec<IndexRow>, mirror: bool) -> Result<BTreeMap<String, KeyListing>, RulesError> {
    let mut by_key: BTreeMap<String, KeyListing> = BTreeMap::new();
    let mut last: Option<String> = None;
    for r in rows {
        if !is_entry_key(&r.key) {
            continue;
        }
        // The mirror stores versions as files named by id.
        if mirror && r.version_id.as_deref().is_some_and(|v| !safe_version_id(v)) {
            return Err(RulesError::BadVersionId);
        }
        if last.as_deref() != Some(r.key.as_str()) {
            if by_key.contains_key(&r.key) {
                return Err(RulesError::ListingOrder);
            }
            last = Some(r.key.clone());
        }
        let t = by_key.entry(r.key.clone()).or_default();
        if r.is_delete_marker {
            t.delete_markers += 1;
        } else {
            // A mirror has no listing of its own to trust: S3 lists a key's versions newest
            // first, so a later row with a later stored time is not S3 order (an old-format,
            // oldest-first mirror). Refused, never reinterpreted (it would pick another version).
            if mirror
                && t.versions
                    .last()
                    .is_some_and(|prev: &IndexRow| r.stored_at > prev.stored_at)
            {
                return Err(RulesError::ListingOrder);
            }
            t.versions.push(r);
        }
    }
    for t in by_key.values_mut() {
        t.versions.reverse();
    }
    Ok(by_key)
}

/// A mirror's rows (`index.json`), kept in S3's listing order. Version ids must be safe file names.
pub fn group_rows(rows: Vec<IndexRow>) -> Result<BTreeMap<String, KeyListing>, RulesError> {
    group(rows, true)
}

/// Rows as S3's ListObjectVersions returned them (the live reader).
pub fn group_listed(rows: Vec<IndexRow>) -> Result<BTreeMap<String, KeyListing>, RulesError> {
    group(rows, false)
}

/// Where a new row goes in a mirror's rows so they stay in S3's listing order: with its key's
/// rows, ahead of them (it is the newest), and keys in byte order.
pub fn listing_position(rows: &[IndexRow], key: &str) -> usize {
    rows.iter()
        .position(|r| r.key.as_str() >= key)
        .unwrap_or(rows.len())
}

/// One fetched object version: its bytes (read up to [`READ_CAP`]) and the checksum metadata
/// that came with it (the GET response's headers, or the mirror's listing row).
#[derive(Debug, Clone, PartialEq)]
pub struct Fetched {
    pub bytes: Vec<u8>,
    pub checksum_sha256: Option<String>,
    pub checksum_type: Option<String>,
}

/// §34.1, §69.4: Ok((bytes, true)) only for a FULL_OBJECT SHA-256 that matches; Ok((bytes, false))
/// for anything else (none, no type, composite, oversized: a deterministic no-op); Err for a
/// full-object mismatch (a pause).
pub fn checked_body(f: Fetched) -> Result<(Vec<u8>, bool), String> {
    if f.bytes.len() > pb_releaselog::MAX_OBJECT_BYTES {
        // Oversized: a no-op whatever its checksum.
        return Ok((f.bytes, false));
    }
    let full = f.checksum_type.as_deref() == Some("FULL_OBJECT");
    match f.checksum_sha256.as_deref() {
        // A composite value ("<b64>-<parts>") is never a checksum of these bytes.
        Some(want) if full && !want.contains('-') => {
            if s3_checksum_sha256(&f.bytes) != want {
                return Err("checksum mismatch".into());
            }
            Ok((f.bytes, true))
        }
        _ => Ok((f.bytes, false)),
    }
}

/// The `StoredEntry` for one key: its listing, and the oldest version as fetched (or why it could
/// not be). Called with `Err` when the key has no versions is fine: it is not read.
pub fn stored_entry_from(
    key: &str,
    l: &KeyListing,
    oldest: Result<Fetched, String>,
) -> StoredEntry {
    let (stored_at, read) = match l.versions.first() {
        None => (0, Err("no version".to_string())),
        Some(o) => (o.stored_at, oldest.and_then(checked_body)),
    };
    let full_object_checksum = matches!(read, Ok((_, true)));
    StoredEntry {
        key: key.to_string(),
        stored_at,
        versions: l.versions.len() as u32,
        delete_markers: l.delete_markers,
        bytes: read.map(|(b, _)| b),
        full_object_checksum,
    }
}

/// Standard-base64 SHA-256, as S3 reports `x-amz-checksum-sha256`.
pub fn s3_checksum_sha256(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: &str, t: i64, marker: bool, v: Option<&str>) -> IndexRow {
        IndexRow {
            key: key.into(),
            stored_at: t,
            is_delete_marker: marker,
            version_id: v.map(Into::into),
            checksum_sha256: None,
            checksum_type: None,
        }
    }

    fn fetched(bytes: &[u8], sum: Option<String>, ty: Option<&str>) -> Fetched {
        Fetched {
            bytes: bytes.to_vec(),
            checksum_sha256: sum,
            checksum_type: ty.map(Into::into),
        }
    }

    const K: &str = "entries/000000000001.json";

    #[test]
    fn formats_71_95_only_96_hex_attestation_keys() {
        let p = "ab".repeat(48);
        assert!(is_attestation_key(&format!("attestations/{p}.json")));
        for odd in [
            format!("attestations/{}.json", "ab".repeat(47)),
            format!("attestations/{}.json", "AB".repeat(48)),
            format!("attestations/{p}.json/"),
            format!("attestations/../{p}.json"),
            format!("attestations/{p}.txt"),
            format!("other/{p}.json"),
            K.to_string(),
        ] {
            assert!(!is_attestation_key(&odd), "{odd:?}");
        }
        assert!(!is_entry_key(&format!("attestations/{p}.json")));
    }

    #[test]
    fn spec_formats_69_3_only_twelve_digit_entry_keys_count() {
        assert!(is_entry_key(K));
        for odd in [
            "entries/1.json",
            "entries/0000000000001.json",
            "entries/00000000000a.json",
            "entries/000000000001.json ",
            "entries/000000000001.json/",
            "entries/000000000001.txt",
            "entries/a/000000000001.json",
            "entries/../entries/000000000001.json",
            "/entries/000000000001.json",
            "entries/notes.txt",
            "entries/w\u{0}eird.json",
            "other/000000000001.json",
            "",
        ] {
            assert!(!is_entry_key(odd), "{odd:?}");
            // Ignored by both readers: no error, no StoredEntry.
            for g in [group_rows, group_listed] {
                assert!(
                    g(vec![row(odd, 1, false, Some("v"))]).unwrap().is_empty(),
                    "{odd:?}"
                );
            }
        }
        // Mixed: odd keys never disturb the real ones, wherever they sit.
        let g = group_listed(vec![
            row("entries/a.json", 1, false, Some("x")),
            row(K, 2, false, Some("v")),
            row("entries/000000000001.json ", 3, false, Some("y")),
        ])
        .unwrap();
        assert_eq!(g.keys().collect::<Vec<_>>(), [K]);
    }

    #[test]
    fn spec_release_log_unsafe_version_ids_are_refused_by_the_mirror() {
        let long_ok = "a".repeat(1024);
        let too_long = "a".repeat(1025);
        for ok in [
            "a",
            "v0-1",
            "3HL4kqtJlcpXroDTDmJ.rmSpXd3dIbrHY_9-x",
            long_ok.as_str(),
        ] {
            assert!(safe_version_id(ok), "{ok:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "../x",
            "a\\b",
            "a b",
            "é",
            "a\0",
            too_long.as_str(),
        ] {
            assert!(!safe_version_id(bad), "{bad:?}");
            for marker in [false, true] {
                assert_eq!(
                    group_rows(vec![row(K, 0, marker, Some(bad))]),
                    Err(RulesError::BadVersionId),
                    "{bad:?} marker={marker}"
                );
            }
            // The live reader sends the id as a query parameter: never refused there.
            assert!(group_listed(vec![row(K, 0, false, Some(bad))]).is_ok());
        }
    }

    #[test]
    fn spec_formats_69_4_the_oldest_is_the_last_listed_version() {
        // S3 lists newest first; equal LastModified or odd ids never reorder. (A later time listed
        // after an earlier one is trusted from live S3 only; a mirror refuses it, see v028_tests.)
        for (g, oldest_at) in [
            (group_rows as fn(Vec<IndexRow>) -> _, 10),
            (group_listed, 99),
        ] {
            let l = g(vec![
                row(K, 10, true, Some("m")),
                row(K, 10, false, Some("aaa-newest")),
                row(K, oldest_at, false, Some("zzz-oldest")),
            ])
            .unwrap();
            assert_eq!(l[K].versions[0].version_id.as_deref(), Some("zzz-oldest"));
            assert_eq!(l[K].versions.len(), 2);
            assert_eq!(l[K].delete_markers, 1);
        }
    }

    #[test]
    fn spec_formats_24_4_a_keys_rows_must_be_together() {
        let b = "entries/000000000002.json";
        for g in [group_rows, group_listed] {
            assert!(g(vec![
                row(K, 2, false, Some("a2")),
                row(K, 1, false, Some("a1")),
                row(b, 1, true, Some("m")),
                row(b, 1, false, Some("b1"))
            ])
            .is_ok());
            assert_eq!(
                g(vec![
                    row(K, 2, false, Some("a2")),
                    row(b, 1, false, Some("b1")),
                    row(K, 1, false, Some("a1"))
                ]),
                Err(RulesError::ListingOrder)
            );
        }
    }

    #[test]
    fn mirror_rows_are_inserted_in_listing_order() {
        let b = "entries/000000000002.json";
        let mut rows = vec![row(K, 1, false, Some("k1")), row(b, 1, false, Some("b1"))];
        // A newer delete marker on K goes ahead of K's rows, not at the end.
        let at = listing_position(&rows, K);
        rows.insert(at, row(K, 5, true, Some("m")));
        // A new key 3 goes after key 2.
        let c = "entries/000000000003.json";
        let at = listing_position(&rows, c);
        rows.insert(at, row(c, 6, false, Some("c1")));
        let keys: Vec<_> = rows
            .iter()
            .map(|r| (r.key.as_str(), r.version_id.as_deref().unwrap()))
            .collect();
        assert_eq!(keys, [(K, "m"), (K, "k1"), (b, "b1"), (c, "c1")]);
        let g = group_rows(rows).unwrap();
        assert_eq!((g[K].versions.len(), g[K].delete_markers), (1, 1));
    }

    #[test]
    fn spec_formats_69_4_checksum_rules() {
        let good = s3_checksum_sha256(b"hello");
        let wrong = s3_checksum_sha256(b"other");
        // Only exactly FULL_OBJECT with a matching SHA-256 counts; a mismatch there pauses.
        assert_eq!(
            checked_body(fetched(b"hello", Some(good.clone()), Some("FULL_OBJECT"))).unwrap(),
            (b"hello".to_vec(), true)
        );
        assert_eq!(
            checked_body(fetched(b"hello", Some(wrong.clone()), Some("FULL_OBJECT"))).unwrap_err(),
            "checksum mismatch"
        );
        for ty in ["full_object", " FULL_OBJECT", "FULL_OBJECT ", ""] {
            assert_eq!(
                checked_body(fetched(b"hello", Some(good.clone()), Some(ty))).unwrap(),
                (b"hello".to_vec(), false),
                "{ty:?}: exactly FULL_OBJECT (§69.4)"
            );
        }
        // No type (even with a right value), no checksum, a composite: a deterministic no-op.
        assert_eq!(
            checked_body(fetched(b"hello", Some(good.clone()), None)).unwrap(),
            (b"hello".to_vec(), false),
            "§69.4: type must be present"
        );
        assert_eq!(
            checked_body(fetched(b"hello", Some(wrong.clone()), None)).unwrap(),
            (b"hello".to_vec(), false)
        );
        assert_eq!(
            checked_body(fetched(b"hello", None, Some("FULL_OBJECT"))).unwrap(),
            (b"hello".to_vec(), false)
        );
        assert_eq!(
            checked_body(fetched(
                b"hello",
                Some(format!("{wrong}-2")),
                Some("FULL_OBJECT")
            ))
            .unwrap(),
            (b"hello".to_vec(), false)
        );
        assert_eq!(
            checked_body(fetched(b"hello", Some(good), Some("COMPOSITE"))).unwrap(),
            (b"hello".to_vec(), false)
        );
    }

    #[test]
    fn spec_formats_24_2_oversized_object_is_a_no_op() {
        let max = pb_releaselog::MAX_OBJECT_BYTES;
        let big = vec![b'x'; max + 1];
        let (b, full) = checked_body(fetched(
            &big,
            Some(s3_checksum_sha256(&big)),
            Some("FULL_OBJECT"),
        ))
        .unwrap();
        assert_eq!((b.len(), full), (max + 1, false));
        let at = &big[..max];
        assert_eq!(
            checked_body(fetched(
                at,
                Some(s3_checksum_sha256(at)),
                Some("FULL_OBJECT")
            ))
            .unwrap(),
            (at.to_vec(), true),
            "exactly at the cap"
        );
    }

    #[test]
    fn spec_formats_35_1_stored_entries() {
        let k = "entries/000000000003.json";
        let g = group_listed(vec![
            row(k, 7, true, Some("m1")),
            row(k, 8, true, Some("m2")),
        ])
        .unwrap();
        let se = stored_entry_from(k, &g[k], Err("never fetched".into()));
        assert_eq!((se.versions, se.delete_markers, se.stored_at), (0, 2, 0));
        assert!(se.bytes.is_err());
        let g = group_listed(vec![row(k, 9, false, Some("v"))]).unwrap();
        let se = stored_entry_from(k, &g[k], Err("NoSuchVersion".into()));
        assert_eq!((se.versions, se.stored_at), (1, 9));
        assert!(se.bytes.is_err() && !se.full_object_checksum);
        let se = stored_entry_from(
            k,
            &g[k],
            Ok(fetched(
                b"x",
                Some(s3_checksum_sha256(b"x")),
                Some("FULL_OBJECT"),
            )),
        );
        assert_eq!(se.bytes.as_deref().unwrap(), b"x");
        assert!(se.full_object_checksum);
    }

    #[test]
    fn spec_formats_24_5_s3_checksum_is_standard_base64_of_sha256() {
        assert_eq!(
            s3_checksum_sha256(b""),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
    }

    #[test]
    fn index_rows_round_trip_in_the_mirror_format() {
        let r = IndexRow {
            checksum_sha256: Some("x".into()),
            ..row(K, 5, false, None)
        };
        let j = serde_json::to_value(&r).unwrap();
        assert_eq!(
            j,
            serde_json::json!({"key": K, "stored_at": 5, "checksum_sha256": "x"})
        );
        assert_eq!(serde_json::from_value::<IndexRow>(j).unwrap(), r);
        assert!(serde_json::from_value::<IndexRow>(
            serde_json::json!({"key": "k", "stored_at": 1, "etag": "x"})
        )
        .is_err());
    }
}

#[cfg(test)]
mod v028_tests {
    use super::*;

    fn row(key: &str, t: i64, marker: bool, v: &str) -> IndexRow {
        IndexRow {
            key: key.into(),
            stored_at: t,
            is_delete_marker: marker,
            version_id: Some(v.into()),
            checksum_sha256: None,
            checksum_type: None,
        }
    }
    const K: &str = "entries/000000000001.json";

    #[test]
    fn an_oldest_first_mirror_is_refused_not_reinterpreted() {
        // Security review N1: live S3 order [v2 t=20, marker, v1 t=10] → oldest v1. The same
        // rows oldest-first in a mirror must not silently pick v2.
        let s3 = vec![
            row(K, 20, false, "v2"),
            row(K, 15, true, "m"),
            row(K, 10, false, "v1"),
        ];
        assert_eq!(
            group_rows(s3.clone()).unwrap()[K].versions[0]
                .version_id
                .as_deref(),
            Some("v1")
        );
        assert_eq!(
            group_listed(s3).unwrap()[K].versions[0]
                .version_id
                .as_deref(),
            Some("v1")
        );
        let old_order = vec![
            row(K, 10, false, "v1"),
            row(K, 15, true, "m"),
            row(K, 20, false, "v2"),
        ];
        assert_eq!(group_rows(old_order.clone()), Err(RulesError::ListingOrder));
        // The live reader trusts S3's order (times can tie or skew).
        assert_eq!(
            group_listed(old_order).unwrap()[K].versions[0]
                .version_id
                .as_deref(),
            Some("v2")
        );
        // Equal times are fine in either.
        assert!(group_rows(vec![row(K, 10, false, "b"), row(K, 10, false, "a")]).is_ok());
    }

    #[test]
    fn odd_rows_never_disturb_a_key() {
        // Test review: an odd row between two rows of one key; an odd key with an unsafe id.
        let g = group_rows(vec![
            row(K, 2, false, "new"),
            row("entries/x.json", 1, false, "../bad"),
            row(K, 1, false, "old"),
        ])
        .unwrap();
        assert_eq!(g[K].versions[0].version_id.as_deref(), Some("old"));
        assert_eq!(g.len(), 1);
        let rows = vec![
            row("entries/0.bak", 1, false, "a"),
            row(K, 1, false, "k"),
            row("entries/zzz.json", 1, false, "z"),
        ];
        assert_eq!(listing_position(&rows, "entries/000000000002.json"), 2);
        assert_eq!(listing_position(&rows, K), 1);
    }
}
