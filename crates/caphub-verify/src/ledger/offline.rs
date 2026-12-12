//! A downloaded stream on disk, for `caphub verify stream --dir`:
//! - `tag-key.json`: `{"stream": "<name>", "tag_key": "0x<64 hex>"}` (GET …/tag-key);
//! - `pages/*.json`: `StreamPage`s from GET …/records, any number, any order;
//! - `roots/<n>.root.json`: signed `EpochRoot`s from the public store (§49.6);
//! - `leafsets/<n>.lset`: leaf-set files from the public store.
//!
//! Pages should come from one download pass: a record served as pending before a later record
//! served as anchored is refused, as pb-ledger refuses it in one live read.
//!
//! Download roots and leaf sets before pages: a record appended and sealed after the pages were
//! fetched is otherwise indistinguishable from a withheld one, and is refused.
//!
//! Pages are parsed with `from_slice_checked` (FORMATS §1): a float or a non-canonical integer
//! notation (`1.0`, `1e2`, `-0`) anywhere in a page, including inside an event, is refused as
//! malformed served data, although strict JCS (§49.1) would read `1.0` as the integer 1. pb-ledger
//! serves canonical bytes, so only a hostile or broken server is affected, and the outcome is a
//! refusal, never a pass.
//!
//! Regular files only (no symlinks), size-capped.

use std::collections::BTreeMap;
use std::path::Path;

use pb_formats::ledger::EpochRoot;
use serde::Deserialize;

use super::core::parse_hex_bytes;
use super::stream::{ServedRecord, StreamPage};

const MAX_PAGE: u64 = 64 << 20;
const MAX_SMALL: u64 = 1 << 20;
/// Files per directory (pages, roots, leaf sets): bounds memory with the per-file caps.
const MAX_FILES: usize = 4096;
/// All pages together.
const MAX_PAGES_TOTAL: u64 = 1 << 30;
/// Largest leaf set: 16384 pairs plus header and buckets.
const MAX_LEAFSET: u64 = 22 + 4 * 255 + 64 * 16_384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TagKeyFile {
    stream: String,
    tag_key: String,
}

pub struct Downloaded {
    pub stream: String,
    pub tag_key: Vec<u8>,
    pub head: u64,
    pub records: Vec<ServedRecord>,
    pub roots: BTreeMap<u64, EpochRoot>,
    pub leafsets: BTreeMap<u64, Vec<u8>>,
}

/// Reads a regular file of at most `cap` bytes. A non-regular file or an I/O error is a local
/// problem (`Unreadable`). Too many bytes is `Served` when `cap` is the format's own maximum (a
/// root or a leaf set the ledger made too big), `Unreadable` when it is only our resource limit.
fn read_capped(p: &Path, cap: u64, over_cap_is_served: bool) -> Result<Vec<u8>, LoadError> {
    let too_big = |what: String| {
        if over_cap_is_served {
            LoadError::Served(what)
        } else {
            LoadError::Unreadable(what)
        }
    };
    let m = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if !m.file_type().is_file() {
        return Err(format!("{}: not a regular file", p.display()).into());
    }
    if m.len() > cap {
        return Err(too_big(format!("{}: larger than {cap} bytes", p.display())));
    }
    // Read at most cap+1 bytes: a file that grew after the size check is refused, not slurped.
    use std::io::Read;
    let mut buf = Vec::new();
    std::fs::File::open(p)
        .and_then(|f| f.take(cap + 1).read_to_end(&mut buf))
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if buf.len() as u64 > cap {
        return Err(too_big(format!("{}: larger than {cap} bytes", p.display())));
    }
    Ok(buf)
}

fn files(dir: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
        Ok(m) if !m.file_type().is_dir() => {
            return Err(format!(
                "{}: not a directory (symlinks are refused)",
                dir.display()
            ))
        }
        Ok(_) => {}
    }
    let mut v = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .map(|e| e.map(|e| e.path()).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    if v.len() > MAX_FILES {
        return Err(format!("{}: more than {MAX_FILES} files", dir.display()));
    }
    v.sort();
    Ok(v)
}

/// `<n>.<ext>` → n.
fn epoch_of(p: &Path, ext: &str) -> Result<u64, String> {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.strip_suffix(ext)
        .and_then(|n| n.parse::<u64>().ok().filter(|v| v.to_string() == n))
        .filter(|n| *n >= 1)
        .ok_or_else(|| format!("{}: expected <epoch>{ext}", p.display()))
}

/// Why a download could not be used. `Served`: what the ledger served is malformed or
/// contradictory (a refusal, exit 1). `Unreadable`: the local download itself (missing, too big,
/// symlinked, misnamed) cannot be read (exit 2). Neither is ever a pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    Served(String),
    Unreadable(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Served(s) | LoadError::Unreadable(s) => f.write_str(s),
        }
    }
}

impl From<String> for LoadError {
    fn from(s: String) -> Self {
        LoadError::Unreadable(s)
    }
}

pub fn load(dir: &Path) -> Result<Downloaded, LoadError> {
    if !std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_dir()) {
        return Err(format!("{}: not a directory (symlinks are refused)", dir.display()).into());
    }
    let tk: TagKeyFile = pb_formats::canonical::from_slice_checked(&read_capped(
        &dir.join("tag-key.json"),
        MAX_SMALL,
        true,
    )?)
    .map_err(|e| LoadError::Served(format!("tag-key.json: {e}")))?;
    let tag_key = parse_hex_bytes(&tk.tag_key)
        .ok_or_else(|| LoadError::Served("tag-key.json: tag_key is not 0x-hex".into()))?;
    let mut head = 0;
    let mut records: Vec<ServedRecord> = Vec::new();
    let mut total: u64 = 0;
    for p in files(&dir.join("pages"))? {
        let bytes = read_capped(&p, MAX_PAGE, false)?;
        total += bytes.len() as u64;
        if total > MAX_PAGES_TOTAL {
            return Err(format!("pages/: more than {MAX_PAGES_TOTAL} bytes in all").into());
        }
        let pg: StreamPage = pb_formats::canonical::from_slice_checked(&bytes)
            .map_err(|e| LoadError::Served(format!("{}: {e}", p.display())))?;
        if pg.stream != tk.stream {
            return Err(LoadError::Served(format!(
                "{}: page for another stream",
                p.display()
            )));
        }
        head = head.max(pg.head);
        records.extend(pg.records);
    }
    // Pages may overlap or come in any order: order by seq; exact duplicates are dropped, two
    // different records at one seq are a fault (the stream verifier then sees the gap or mismatch).
    records.sort_by_key(|r| r.seq);
    let mut dedup: Vec<ServedRecord> = Vec::with_capacity(records.len());
    for r in records {
        if let Some(last) = dedup.last() {
            if last.seq == r.seq {
                if !same_record(last, &r) {
                    return Err(LoadError::Served(format!(
                        "two different records served for seq {}",
                        r.seq
                    )));
                }
                continue;
            }
        }
        dedup.push(r);
    }
    let mut roots = BTreeMap::new();
    for p in files(&dir.join("roots"))? {
        let n = epoch_of(&p, ".root.json")?;
        let r: EpochRoot = super::epoch::parse_epoch_root(&read_capped(&p, MAX_SMALL, true)?)
            .map_err(|e| LoadError::Served(format!("{}: {e}", p.display())))?;
        if roots.insert(n, r).is_some() {
            return Err(format!("two root files for epoch {n}").into());
        }
    }
    let mut leafsets = BTreeMap::new();
    for p in files(&dir.join("leafsets"))? {
        let n = epoch_of(&p, ".lset")?;
        if leafsets
            .insert(n, read_capped(&p, MAX_LEAFSET, true)?)
            .is_some()
        {
            return Err(format!("two leaf-set files for epoch {n}").into());
        }
    }
    Ok(Downloaded {
        stream: tk.stream,
        tag_key,
        head,
        records: dedup,
        roots,
        leafsets,
    })
}

/// Two served copies of one record must be identical in every field: a copy that differs only in
/// its epoch, index, proof or event bytes is a conflicting answer, never silently dropped.
fn same_record(a: &ServedRecord, b: &ServedRecord) -> bool {
    a.event.get() == b.event.get()
        && a.event_jcs_b64u == b.event_jcs_b64u
        && a.seq == b.seq
        && a.prev == b.prev
        && a.salt == b.salt
        && a.tag == b.tag
        && a.leaf == b.leaf
        && a.epoch == b.epoch
        && a.index == b.index
        && a.proof == b.proof
        && a.anchor.as_ref().map(|x| x.get()) == b.anchor.as_ref().map(|x| x.get())
}
