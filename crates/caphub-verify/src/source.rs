//! Where release-log objects come from.
//!
//! A local mirror is a directory with `index.json`: one row per S3 object version or delete
//! marker, as ListObjectVersions reports them, each version with S3's `x-amz-checksum-sha256`
//! (base64). A key's single version is stored at `<dir>/<key>`; when a key has several versions,
//! each is stored at `<dir>/versions/<version_id>`.
//!
//! The rows are in S3's ListObjectVersions order (a key's rows together, newest first), never
//! re-sorted: the last version row of a key is its oldest version, the object (FORMATS §69.4).
//!
//! The listing and checksum rules (FORMATS §24.4–24.5, §34.1, §35.1, §69.3–69.4: only keys
//! exactly `entries/<12 digits>.json` are considered, others ignored; the oldest version is the
//! object; delete markers counted; a full-object checksum counts only with checksum_type
//! FULL_OBJECT, otherwise a deterministic no-op; a mismatch a pause; objects read up to 1 MiB + 1
//! byte) live in `caphub_s3::rules`, shared with the live S3 reader so the two cannot drift. This
//! module only reads the mirror's files: never through a symlink (index.json, entries/, versions/
//! and each object must be plain), never outside `entries/` and `versions/` (odd keys are ignored
//! and unsafe version ids refused before any path is built). A mirror is only as trustworthy as
//! whoever made it: its index carries the S3 times and checksum metadata. All log rules live in
//! `pb-releaselog`.

use std::path::Path;

use caphub_s3::rules::{group_rows, stored_entry_from, Fetched, RulesError, READ_CAP};
use pb_releaselog::StoredEntry;

pub use caphub_s3::rules::{s3_checksum_sha256, IndexRow, KeyListing};

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("cannot read {0}: {1}")]
    Io(String, std::io::Error),
    #[error("index.json is not valid: {0}")]
    Index(serde_json::Error),
    #[error("index.json lists a key outside entries/: {0}")]
    BadKey(String),
    #[error("index.json lists an unsafe version id")]
    BadVersionId,
    #[error("index.json: {0}")]
    Rules(String),
}

impl From<RulesError> for SourceError {
    fn from(e: RulesError) -> Self {
        match e {
            RulesError::BadKey(k) => SourceError::BadKey(k),
            RulesError::BadVersionId => SourceError::BadVersionId,
            other => SourceError::Rules(other.to_string()),
        }
    }
}

/// The oldest version's file and the checksum metadata from its index row.
fn fetch_oldest(dir: &Path, key: &str, l: &KeyListing) -> Result<Fetched, String> {
    let oldest = l.versions.first().ok_or("no version")?;
    let path = match (&oldest.version_id, l.versions.len()) {
        (_, 1) => dir.join(key),
        (Some(v), _) => dir.join("versions").join(v),
        (None, _) => return Err("several versions without version ids".into()),
    };
    Ok(Fetched {
        bytes: read_bounded(&path)?,
        checksum_sha256: oldest.checksum_sha256.clone(),
        checksum_type: oldest.checksum_type.clone(),
    })
}

/// Reads a regular file (never through a symlink), at most `READ_CAP` bytes.
fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let m = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !m.file_type().is_file() {
        return Err("not a regular file".into());
    }
    let mut out = Vec::new();
    std::fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(READ_CAP as u64)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// Largest index.json read (a listing of about a million rows).
pub const MAX_INDEX_BYTES: u64 = 256 << 20;

/// `true` if `p` is a real directory (not a symlink to one) or does not exist; a mirror's
/// `entries/` and `versions/` must not lead outside the mirror.
fn plain_dir_or_absent(p: &Path) -> bool {
    match std::fs::symlink_metadata(p) {
        Ok(m) => m.file_type().is_dir(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

pub fn read_mirror(dir: &Path) -> Result<Vec<StoredEntry>, SourceError> {
    use std::io::Read;
    let idx_path = dir.join("index.json");
    let io = |e| SourceError::Io(idx_path.display().to_string(), e);
    // A regular file (never a symlink, FIFO or device), and never more than the cap read, even if
    // it grows after the check.
    let m = std::fs::symlink_metadata(&idx_path).map_err(io)?;
    if !m.file_type().is_file() {
        return Err(io(std::io::Error::other(
            "index.json is not a regular file",
        )));
    }
    if m.len() > MAX_INDEX_BYTES {
        return Err(io(std::io::Error::other("index.json larger than 256 MiB")));
    }
    let mut raw = Vec::new();
    std::fs::File::open(&idx_path)
        .and_then(|f| f.take(MAX_INDEX_BYTES + 1).read_to_end(&mut raw))
        .map_err(io)?;
    if raw.len() as u64 > MAX_INDEX_BYTES {
        return Err(io(std::io::Error::other("index.json larger than 256 MiB")));
    }
    for sub in ["entries", "versions"] {
        if !plain_dir_or_absent(&dir.join(sub)) {
            return Err(io(std::io::Error::other(format!(
                "{sub}/ is not a plain directory (symlinks are refused)"
            ))));
        }
    }
    let rows: Vec<IndexRow> = serde_json::from_slice(&raw).map_err(SourceError::Index)?;
    Ok(group_rows(rows)?
        .into_iter()
        .map(|(key, l)| {
            let fetched = if l.versions.is_empty() {
                Err("no version".to_string())
            } else {
                fetch_oldest(dir, &key, &l)
            };
            stored_entry_from(&key, &l, fetched)
        })
        .collect())
}

// The pure rules (key and version-id safety, oldest-version order, checksum classes, the S3
// checksum form) are tested in caphub-s3; these tests cover the mirror's files.
#[cfg(test)]
mod tests {
    use super::*;

    fn mirror_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("caphub-src-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("entries")).unwrap();
        std::fs::create_dir_all(d.join("versions")).unwrap();
        d
    }

    fn write_index(d: &Path, rows: serde_json::Value) {
        std::fs::write(d.join("index.json"), serde_json::to_vec(&rows).unwrap()).unwrap();
    }

    #[test]
    fn spec_formats_24_4_oldest_version_is_read_from_versions_dir_not_the_key_path() {
        let d = mirror_dir("multi");
        let k = "entries/000000000001.json";
        std::fs::write(d.join(k), b"newest at key path").unwrap();
        std::fs::write(d.join("versions/v-old"), b"oldest").unwrap();
        std::fs::write(d.join("versions/v-new"), b"newer").unwrap();
        write_index(
            &d,
            serde_json::json!([
                {"key": k, "stored_at": 20, "version_id": "v-new", "checksum_sha256": s3_checksum_sha256(b"newer"), "checksum_type": "FULL_OBJECT"},
                {"key": k, "stored_at": 10, "version_id": "v-old", "checksum_sha256": s3_checksum_sha256(b"oldest"), "checksum_type": "FULL_OBJECT"},
            ]),
        );
        let e = read_mirror(&d).unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].versions, 2);
        assert_eq!(e[0].stored_at, 10);
        assert_eq!(e[0].bytes.as_deref().unwrap(), b"oldest");
        assert!(e[0].full_object_checksum);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_formats_24_5_several_versions_without_version_ids_is_unfetchable_not_a_guess() {
        let d = mirror_dir("noids");
        let k = "entries/000000000001.json";
        std::fs::write(d.join(k), b"x").unwrap();
        write_index(
            &d,
            serde_json::json!([
                {"key": k, "stored_at": 2, "checksum_sha256": s3_checksum_sha256(b"x")},
                {"key": k, "stored_at": 1, "checksum_sha256": s3_checksum_sha256(b"x")},
            ]),
        );
        let e = read_mirror(&d).unwrap();
        assert_eq!(e[0].versions, 2);
        assert!(e[0].bytes.is_err());
        assert!(!e[0].full_object_checksum);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_formats_24_4_delete_marker_only_key_has_no_versions_and_no_bytes() {
        let d = mirror_dir("markeronly");
        let k = "entries/000000000003.json";
        write_index(
            &d,
            serde_json::json!([
                {"key": k, "stored_at": 8, "is_delete_marker": true, "version_id": "m1"},
                {"key": k, "stored_at": 7, "is_delete_marker": true, "version_id": "m2"},
            ]),
        );
        let e = read_mirror(&d).unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].key, k);
        assert_eq!((e[0].versions, e[0].delete_markers), (0, 2));
        assert_eq!(e[0].stored_at, 0, "markers never give a stored time");
        assert!(e[0].bytes.is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_formats_34_1_checksum_classes_through_the_mirror() {
        // The shared rules applied to mirror files: right full-object checksum counts, a wrong
        // one pauses, none or composite is a deterministic no-op.
        let d = mirror_dir("checksums");
        let keys = ["1", "2", "3", "4", "5"].map(|n| format!("entries/00000000000{n}.json"));
        for k in &keys {
            std::fs::write(d.join(k), b"hello").unwrap();
        }
        let good = s3_checksum_sha256(b"hello");
        let wrong = s3_checksum_sha256(b"other");
        write_index(
            &d,
            serde_json::json!([
                {"key": keys[0], "stored_at": 1, "checksum_sha256": good, "checksum_type": "FULL_OBJECT"},
                {"key": keys[1], "stored_at": 1, "checksum_sha256": wrong, "checksum_type": "FULL_OBJECT"},
                {"key": keys[2], "stored_at": 1},
                {"key": keys[3], "stored_at": 1, "checksum_sha256": wrong, "checksum_type": "COMPOSITE"},
                // A correct checksum without checksum_type FULL_OBJECT is a no-op (§69.4).
                {"key": keys[4], "stored_at": 1, "checksum_sha256": good},
            ]),
        );
        let e = read_mirror(&d).unwrap();
        assert!(e[0].full_object_checksum && e[0].bytes.is_ok());
        assert_eq!(e[1].bytes.as_ref().unwrap_err(), "checksum mismatch");
        for se in &e[2..] {
            assert_eq!(se.bytes.as_deref().unwrap(), b"hello");
            assert!(!se.full_object_checksum, "{}", se.key);
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_formats_24_5_missing_object_file_is_unfetchable_whatever_the_checksum() {
        let d = mirror_dir("missing");
        let one = "entries/000000000001.json";
        let two = "entries/000000000002.json";
        write_index(
            &d,
            serde_json::json!([
                {"key": one, "stored_at": 1, "checksum_sha256": s3_checksum_sha256(b"x"), "checksum_type": "FULL_OBJECT"},
                {"key": two, "stored_at": 2, "version_id": "a"},
                {"key": two, "stored_at": 1, "version_id": "b"},
            ]),
        );
        let e = read_mirror(&d).unwrap();
        assert_eq!(e.len(), 2);
        for se in &e {
            assert!(se.bytes.is_err(), "{}", se.key);
            assert!(!se.full_object_checksum, "{}", se.key);
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_formats_24_5_symlinked_or_non_regular_object_is_unfetchable() {
        let d = mirror_dir("symlink");
        let target = d.join("outside.json");
        std::fs::write(&target, b"hello").unwrap();
        let one = "entries/000000000001.json";
        let two = "entries/000000000002.json";
        let three = "entries/000000000003.json";
        std::os::unix::fs::symlink(&target, d.join(one)).unwrap();
        std::fs::create_dir(d.join(two)).unwrap();
        // A symlinked version file is refused the same way.
        std::os::unix::fs::symlink(&target, d.join("versions/v1")).unwrap();
        std::fs::write(d.join("versions/v2"), b"x").unwrap();
        let sum = s3_checksum_sha256(b"hello");
        write_index(
            &d,
            serde_json::json!([
                {"key": one, "stored_at": 1, "checksum_sha256": sum, "checksum_type": "FULL_OBJECT"},
                {"key": two, "stored_at": 1, "checksum_sha256": sum, "checksum_type": "FULL_OBJECT"},
                {"key": three, "stored_at": 2, "version_id": "v2"},
                {"key": three, "stored_at": 1, "version_id": "v1", "checksum_sha256": sum, "checksum_type": "FULL_OBJECT"},
            ]),
        );
        let e = read_mirror(&d).unwrap();
        assert_eq!(e.len(), 3);
        for se in &e {
            assert!(se.bytes.is_err(), "{} must not be read", se.key);
            assert!(!se.full_object_checksum);
        }
        assert_eq!(e[2].bytes.as_ref().unwrap_err(), "not a regular file");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_formats_24_2_oversized_object_is_a_no_op_read_only_up_to_the_cap() {
        let d = mirror_dir("big");
        let k = "entries/000000000001.json";
        let max = pb_releaselog::MAX_OBJECT_BYTES;
        let big = vec![b'x'; max + 100];
        std::fs::write(d.join(k), &big).unwrap();
        // Even with a correct full-object checksum: a flagged no-op, not a pause, bytes capped.
        write_index(
            &d,
            serde_json::json!([{"key": k, "stored_at": 1, "checksum_sha256": s3_checksum_sha256(&big), "checksum_type": "FULL_OBJECT"}]),
        );
        let e = read_mirror(&d).unwrap();
        assert_eq!(e[0].bytes.as_ref().unwrap().len(), max + 1);
        assert!(!e[0].full_object_checksum);
        // Exactly at the cap: an ordinary object, checksum enforced.
        std::fs::write(d.join(k), &big[..max]).unwrap();
        write_index(
            &d,
            serde_json::json!([{"key": k, "stored_at": 1, "checksum_sha256": s3_checksum_sha256(&big[..max]), "checksum_type": "FULL_OBJECT"}]),
        );
        let e = read_mirror(&d).unwrap();
        assert_eq!(e[0].bytes.as_deref().unwrap(), &big[..max]);
        assert!(e[0].full_object_checksum);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_formats_69_3_odd_keys_are_ignored_unsafe_version_ids_fail_the_read() {
        // Only entries/<12 digits>.json keys are read (FORMATS §69.3); any other name, a path
        // trick included, is ignored before any path is built. A version id becomes a file path
        // under versions/, so an unsafe one still fails the whole read.
        let d = mirror_dir("badkey");
        std::fs::write(d.join("entries/000000000001.json"), b"x").unwrap();
        write_index(
            &d,
            serde_json::json!([
                {"key": "entries/000000000001.json", "stored_at": 1},
                {"key": "entries/../../etc/passwd.json", "stored_at": 1},
                {"key": "entries/1.json", "stored_at": 1},
                {"key": "entries/0000000000010.json", "stored_at": 1},
                {"key": "entries/a/000000000002.json", "stored_at": 1},
                {"key": "notes.txt", "stored_at": 1},
            ]),
        );
        let e = read_mirror(&d).unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].key, "entries/000000000001.json");
        write_index(
            &d,
            serde_json::json!([
                {"key": "entries/000000000001.json", "stored_at": 2, "version_id": "../x"},
                {"key": "entries/000000000001.json", "stored_at": 1, "version_id": "b"},
            ]),
        );
        assert!(matches!(read_mirror(&d), Err(SourceError::BadVersionId)));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_formats_69_4_oldest_first_mirror_is_refused_not_misread() {
        // An index that lists a key's versions oldest first (stored_at going up) would make a
        // mirror pick another version than live S3 readers: the read fails (ListingOrder).
        let d = mirror_dir("oldest-first");
        let k = "entries/000000000001.json";
        std::fs::write(d.join("versions/v-old"), b"oldest").unwrap();
        std::fs::write(d.join("versions/v-new"), b"newer").unwrap();
        write_index(
            &d,
            serde_json::json!([
                {"key": k, "stored_at": 10, "version_id": "v-old", "checksum_sha256": s3_checksum_sha256(b"oldest"), "checksum_type": "FULL_OBJECT"},
                {"key": k, "stored_at": 20, "version_id": "v-new", "checksum_sha256": s3_checksum_sha256(b"newer"), "checksum_type": "FULL_OBJECT"},
            ]),
        );
        assert!(matches!(read_mirror(&d), Err(SourceError::Rules(_))));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_formats_11_index_with_unknown_or_malformed_fields_is_refused() {
        let d = mirror_dir("index");
        let k = "entries/000000000001.json";
        for bad in [
            serde_json::json!([{"key": k, "stored_at": 1, "etag": "x"}]),
            serde_json::json!([{"key": k}]),
            serde_json::json!([{"key": k, "stored_at": "1"}]),
            serde_json::json!({"key": k, "stored_at": 1}),
        ] {
            write_index(&d, bad.clone());
            assert!(
                matches!(read_mirror(&d), Err(SourceError::Index(_))),
                "{bad}"
            );
        }
        std::fs::write(d.join("index.json"), b"not json").unwrap();
        assert!(matches!(read_mirror(&d), Err(SourceError::Index(_))));
        std::fs::remove_file(d.join("index.json")).unwrap();
        assert!(matches!(read_mirror(&d), Err(SourceError::Io(..))));
        // An empty listing is a valid (empty) mirror; the log verifier decides what that means.
        write_index(&d, serde_json::json!([]));
        assert!(read_mirror(&d).unwrap().is_empty());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_release_log_symlinked_index_or_folders_are_refused() {
        // index.json as a symlink (e.g. to /dev/zero: size 0, endless read) is refused unread.
        let d = mirror_dir("symlinked-index");
        std::os::unix::fs::symlink("/dev/zero", d.join("index.json")).unwrap();
        assert!(
            matches!(read_mirror(&d), Err(SourceError::Io(_, e)) if e.to_string().contains("not a regular file"))
        );
        std::fs::remove_dir_all(d).unwrap();
        // versions/ (or entries/) as a symlink out of the mirror: refused before any object read,
        // even with ids that would name a real file there.
        let d = mirror_dir("symlinked-versions");
        let outside = mirror_dir("outside-versions");
        std::fs::write(outside.join("versions/secret"), b"not a log object").unwrap();
        std::fs::remove_dir(d.join("versions")).unwrap();
        std::os::unix::fs::symlink(outside.join("versions"), d.join("versions")).unwrap();
        let k = "entries/000000000001.json";
        write_index(
            &d,
            serde_json::json!([
                {"key": k, "stored_at": 2, "version_id": "secret"},
                {"key": k, "stored_at": 1, "version_id": "zz"},
            ]),
        );
        assert!(
            matches!(read_mirror(&d), Err(SourceError::Io(_, e)) if e.to_string().contains("versions/"))
        );
        // entries/ as a symlink (versions/ a real directory again).
        std::fs::remove_file(d.join("versions")).unwrap();
        std::fs::create_dir(d.join("versions")).unwrap();
        std::fs::remove_dir(d.join("entries")).unwrap();
        std::os::unix::fs::symlink(outside.join("entries"), d.join("entries")).unwrap();
        assert!(matches!(read_mirror(&d), Err(SourceError::Io(..))));
        std::fs::remove_dir_all(d).unwrap();
        std::fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn spec_release_log_index_over_256_mib_is_refused_before_reading() {
        let d = mirror_dir("hugeindex");
        // A sparse file: its size is over the cap without writing 256 MiB.
        let f = std::fs::File::create(d.join("index.json")).unwrap();
        f.set_len(MAX_INDEX_BYTES + 1).unwrap();
        assert!(
            matches!(read_mirror(&d), Err(SourceError::Io(_, e)) if e.to_string().contains("256 MiB"))
        );
        std::fs::remove_dir_all(d).unwrap();
    }
}
