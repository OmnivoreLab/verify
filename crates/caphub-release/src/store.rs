//! Where the release log lives (FORMATS §24.5–24.6).
//!
//! [`ObjectStore`] is the port: list one key's versions and fetch the oldest with its checksum (as
//! a `StoredEntry`, exactly what pb-releaselog reads), and PUT only if the key is new
//! (`If-None-Match: *`) with `x-amz-checksum-sha256`. The S3 adapter (aws-sigv4 + HTTPS) lives in
//! its own crate; [`LocalStore`] keeps a directory in cli-verify's mirror format (`index.json` +
//! objects), read back through cli-verify's own mirror reader, for tests and the local stack.

use std::io::Write;
use std::path::{Path, PathBuf};

use caphub_s3::rules::{listing_position, s3_checksum_sha256, IndexRow};
use caphub_verify::source::read_mirror;
use pb_formats::UnixMillis;
use pb_releaselog::StoredEntry;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{0}")]
    Io(String),
    #[error("the store refused the request: {0}")]
    Refused(String),
}

/// What an only-if-new PUT did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Put {
    Created,
    /// HTTP 412: the key already holds an object version.
    Exists,
}

pub trait ObjectStore {
    /// One key as S3's version listing reports it, with the oldest version's bytes fetched in
    /// checksum mode. A key with no versions has `versions == 0`.
    fn entry(&self, key: &str) -> Result<StoredEntry, StoreError>;
    /// PUT `bytes` at `key` with `If-None-Match: *` and `x-amz-checksum-sha256` (§24.5–24.6). A key
    /// holding only delete markers is free (§35.1).
    fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<Put, StoreError>;
    /// FORMATS §71.95: create-only upload of `attestations/<pcr0>.json`. Only an s3:// store does
    /// this; a mirror directory is written by the caller.
    fn put_archive_if_absent(&self, key: &str, _bytes: &[u8]) -> Result<ArchivePut, StoreError> {
        Err(StoreError::Refused(format!(
            "{key}: this store takes no archives"
        )))
    }
}

/// The result of a create-only archive upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchivePut {
    Created,
    /// The key's current version holds exactly these bytes.
    AlreadySame,
    /// The key holds other bytes: never a success.
    Conflict,
}

impl<T: ObjectStore + ?Sized> ObjectStore for &T {
    fn entry(&self, key: &str) -> Result<StoredEntry, StoreError> {
        (**self).entry(key)
    }
    fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<Put, StoreError> {
        (**self).put_if_absent(key, bytes)
    }
    fn put_archive_if_absent(&self, key: &str, bytes: &[u8]) -> Result<ArchivePut, StoreError> {
        (**self).put_archive_if_absent(key, bytes)
    }
}

pub fn now_ms() -> UnixMillis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// A local mirror directory. Writers in several processes serialise on `index.lock`.
#[derive(Debug, Clone)]
pub struct LocalStore {
    dir: PathBuf,
}

fn io(what: &str, e: impl std::fmt::Display) -> StoreError {
    StoreError::Io(format!("{what}: {e}"))
}

struct IndexLock(PathBuf);
impl Drop for IndexLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

impl LocalStore {
    /// Opens (creating if needed) a mirror directory.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        std::fs::create_dir_all(dir.join("entries")).map_err(|e| io("creating the store", e))?;
        let idx = dir.join("index.json");
        if !idx.exists() {
            std::fs::write(&idx, b"[]").map_err(|e| io("index.json", e))?;
        }
        Ok(LocalStore {
            dir: dir.to_path_buf(),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn rows(&self) -> Result<Vec<IndexRow>, StoreError> {
        let raw = std::fs::read(self.dir.join("index.json")).map_err(|e| io("index.json", e))?;
        serde_json::from_slice(&raw).map_err(|e| io("index.json", e))
    }

    fn lock(&self) -> Result<IndexLock, StoreError> {
        let p = self.dir.join("index.lock");
        for _ in 0..200 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&p)
            {
                Ok(_) => return Ok(IndexLock(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // A writer killed while holding the lock leaves it behind: break it after a minute.
                    let stale = std::fs::metadata(&p)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age > std::time::Duration::from_secs(60));
                    if stale {
                        let _ = std::fs::remove_file(&p);
                        continue;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10))
                }
                Err(e) => return Err(io("index.lock", e)),
            }
        }
        Err(StoreError::Io(
            "index.lock is held by another writer".into(),
        ))
    }

    fn write_rows(&self, rows: &[IndexRow]) -> Result<(), StoreError> {
        let json = serde_json::to_vec_pretty(rows).map_err(|e| io("index.json", e))?;
        let tmp = self.dir.join("index.json.tmp");
        let mut f = std::fs::File::create(&tmp).map_err(|e| io("index.json.tmp", e))?;
        f.write_all(&json)
            .and_then(|_| f.sync_all())
            .map_err(|e| io("index.json.tmp", e))?;
        std::fs::rename(&tmp, self.dir.join("index.json")).map_err(|e| io("index.json", e))
    }

    /// Test and local-stack helper: add a delete marker at `key` (as S3 would).
    pub fn add_delete_marker(&self, key: &str) -> Result<(), StoreError> {
        let _l = self.lock()?;
        let mut rows = self.rows()?;
        // In S3's listing order: ahead of the key's other rows (it is the newest).
        rows.insert(
            listing_position(&rows, key),
            IndexRow {
                key: key.into(),
                stored_at: now_ms(),
                is_delete_marker: true,
                version_id: None,
                checksum_sha256: None,
                checksum_type: None,
            },
        );
        self.write_rows(&rows)
    }
}

fn valid_key(key: &str) -> bool {
    pb_releaselog::key_number(key).is_some()
        && pb_releaselog::entry_key(pb_releaselog::key_number(key).unwrap_or(0)) == key
}

impl ObjectStore for LocalStore {
    fn entry(&self, key: &str) -> Result<StoredEntry, StoreError> {
        let all = read_mirror(&self.dir).map_err(|e| io("reading the mirror", e))?;
        Ok(all
            .into_iter()
            .find(|e| e.key == key)
            .unwrap_or(StoredEntry {
                key: key.to_string(),
                stored_at: 0,
                versions: 0,
                delete_markers: 0,
                bytes: Err("no version".into()),
                full_object_checksum: false,
            }))
    }

    fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<Put, StoreError> {
        if !valid_key(key) {
            return Err(StoreError::Refused(format!("{key} is not an entry key")));
        }
        let _l = self.lock()?;
        let mut rows = self.rows()?;
        if rows.iter().any(|r| r.key == key && !r.is_delete_marker) {
            return Ok(Put::Exists);
        }
        let path = self.dir.join(key);
        let mut f = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(Put::Exists),
            Err(e) => return Err(io(key, e)),
        };
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| io(key, e))?;
        rows.insert(
            listing_position(&rows, key),
            IndexRow {
                key: key.into(),
                stored_at: now_ms(),
                is_delete_marker: false,
                version_id: None,
                checksum_sha256: Some(s3_checksum_sha256(bytes)),
                checksum_type: Some("FULL_OBJECT".into()),
            },
        );
        self.write_rows(&rows)?;
        Ok(Put::Created)
    }
}
