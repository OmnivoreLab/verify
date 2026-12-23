//! The public release logs built into caphub, and an anonymous fetch of one into a local mirror
//! (`index.json` + `entries/`), so plain `caphub verify` needs no `--mirror`.
//!
//! Anonymous on purpose: no AWS credentials are read or sent. ListObjectVersions is not public, so
//! the index is built from each entry's GET (Last-Modified, x-amz-checksum-sha256/-type) for
//! `entries/000000000001.json` upward until the first missing one. That sees one (the current)
//! version per key and no delete markers or stray keys; with the bucket's only-if-new and Object
//! Lock rules a real entry has exactly one version. Whatever the fetch returns, `verify release`
//! still checks the hash chain, the signatures and the built-in trust root.

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use sha2::{Digest, Sha256};

use crate::ct::{client_config, request, Endpoint};

/// Which public log plain `caphub verify` checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Log {
    Dev,
    Prod,
}

impl Log {
    pub fn name(self) -> &'static str {
        match self {
            Log::Dev => "dev",
            Log::Prod => "prod",
        }
    }
    /// The `log` value this log's box-config carries.
    pub fn box_config_name(self) -> &'static str {
        self.name()
    }
    /// SHA-256 of release-log entry 1 (signing-box `release/trust-root.<log>.sha256`), if pinned.
    pub fn trust_root(self) -> Option<&'static str> {
        match self {
            Log::Dev => Some("f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9"),
            Log::Prod => None,
        }
    }
    /// The log bucket's public base URL, if the log exists.
    pub fn bucket_url(self) -> Option<&'static str> {
        match self {
            Log::Dev => {
                Some("https://caphub-pb-dev-releaselog-672405540708.s3.eu-central-1.amazonaws.com")
            }
            Log::Prod => None,
        }
    }
}

const STAGING_KEYS_HOST: &str = "keys-staging.caphub.app";
const STAGING_CF_WHY: &str =
    "pinned certificate without an attested box key: Cloudflare Universal SSL *.caphub.app, keys-staging host (log `dev`)";

/// Pinned certificates of the `dev` log: Cloudflare Universal SSL
/// certificates for `*.capcore.dev` that the edge serves. They cover keys.capcore.dev but
/// carry no attested box key; verify reports them as known instead of alarming.
/// Any other certificate still alarms,
/// and prod has none.
///
/// The `dev` log also pins certificates for the keys-staging host:
/// the five Cloudflare Universal SSL certificates for caphub.app/*.caphub.app
/// (Cert Spotter, 2026-12-10) are pinned by their full certificate SHA-256 as well, and are known
/// only while keys-staging.caphub.app is checked; any other *.caphub.app certificate still alarms.
const DEV_KNOWN_CERTS: &[crate::cert::KnownCert] = &[
    crate::cert::KnownCert {
        // Sectigo Public Server Authentication CA DV E36
        issuer_der_sha256: "bb9fc35a6a76228e1569b8c43d2cfd23474da5ffdd97d07a1613ae1493ce12cc",
        serial: "fca456340f369d45cb94f0c1b6c9a6c7",
        spki_sha256: "5df503ccec55026800144b2c82481bc23b6bb1e304c46d715371b3965e21087b",
        cert_sha256: None,
        only_host: None,
        why:
            "pinned certificate without an attested box key: Cloudflare Universal SSL *.capcore.dev",
    },
    crate::cert::KnownCert {
        // Let's Encrypt YE1
        issuer_der_sha256: "5836feaed6b20f8da111d1571e662aa72c18145454d2e300b122a0cd3e177f39",
        serial: "58ae8a50da514a58114549ad9622ff08c33",
        spki_sha256: "8523d3ccd8ff701ab2be4e1070655aeefac00090f8cf78a062b2bee86e271c46",
        cert_sha256: None,
        only_host: None,
        why:
            "pinned certificate without an attested box key: Cloudflare Universal SSL *.capcore.dev",
    },
    crate::cert::KnownCert {
        // Let's Encrypt YE1 (serial 05C3251137A1C1522307407941FC724D1631)
        issuer_der_sha256: "5836feaed6b20f8da111d1571e662aa72c18145454d2e300b122a0cd3e177f39",
        serial: "5c3251137a1c1522307407941fc724d1631",
        spki_sha256: "6a88ed33b1604685f1bc3cd6e2d09e79477774d29bd183a917cd3da18cfd7bb2",
        cert_sha256: None,
        only_host: None,
        why:
            "pinned certificate without an attested box key: Cloudflare Universal SSL *.capcore.dev",
    },
    crate::cert::KnownCert {
        // GTS-WE1, CN=caphub.app (*.caphub.app)
        issuer_der_sha256: "90a7b951552ca0f111a277067b8f1a7e1b3994b50c0f59712587ffc9927554f7",
        serial: "95eaefc672873be313cf106998668ee1",
        spki_sha256: "85ea4833da2f128a3b7e7b2dfad51eb979aac631707be0473102ef3c916fca92",
        cert_sha256: Some("c306dfdbdc752c0723a43516056ff27bc4e59e2de1c7e02201d7ee0b4f476faf"),
        only_host: Some(STAGING_KEYS_HOST),
        why: STAGING_CF_WHY,
    },
    crate::cert::KnownCert {
        // GTS-WE1, CN=caphub.app (*.caphub.app)
        issuer_der_sha256: "90a7b951552ca0f111a277067b8f1a7e1b3994b50c0f59712587ffc9927554f7",
        serial: "4030c18c4f88bc1c0ef7707eff04f675",
        spki_sha256: "2e9bd8c48dcedf1cf2a1c490d0aba1d9f79b8de6e44259f0e8f37f7e684222a9",
        cert_sha256: Some("32dd82ce381dc2458b6692b571d92cfa280678846b2c96342adc63def6158a97"),
        only_host: Some(STAGING_KEYS_HOST),
        why: STAGING_CF_WHY,
    },
    crate::cert::KnownCert {
        // Cloudflare-TLS-Issuing-ECC-CA-4, CN=caphub.app (*.caphub.app)
        issuer_der_sha256: "bf4274d9478f4d54b37698dd48bb0781bf5cd6d9e6aa7055f023f17eda13c8b6",
        serial: "1d32d5cfb8170f1f7d77fecb59d6b9ca",
        spki_sha256: "24a383279fb0dc0dd55fd51f4272273f1fd56503da9ca967fc8eef7c0631764b",
        cert_sha256: Some("dfbc9276fc35e57840b4990597b4262b98fe3757163c2a57da35436b6c99076d"),
        only_host: Some(STAGING_KEYS_HOST),
        why: STAGING_CF_WHY,
    },
    crate::cert::KnownCert {
        // GTS-WE1, CN=caphub.app (*.caphub.app)
        issuer_der_sha256: "90a7b951552ca0f111a277067b8f1a7e1b3994b50c0f59712587ffc9927554f7",
        serial: "76be160b82c4f2e7138663a7a4c91295",
        spki_sha256: "9028f46e052f5de7bae38ca0ff79c5a3df714b72543a5cc96f1b97c65f18969f",
        cert_sha256: Some("1993a2e15858e3e65f9aeb55d98bcec4c3debc0a454284f42675b6080a0488be"),
        only_host: Some(STAGING_KEYS_HOST),
        why: STAGING_CF_WHY,
    },
    crate::cert::KnownCert {
        // GTS-WE1, CN=caphub.app (*.caphub.app)
        issuer_der_sha256: "90a7b951552ca0f111a277067b8f1a7e1b3994b50c0f59712587ffc9927554f7",
        serial: "35d44380374d6efb0e5dec8441e233b4",
        spki_sha256: "593e8b6362ed5fb7bfc895371c66094d432c326deb8e00820c4afeb2a191b257",
        cert_sha256: Some("1fc5b8329088a3abb9809549279e537694cb8d9a95b6c93d576c76c801fc9e92"),
        only_host: Some(STAGING_KEYS_HOST),
        why: STAGING_CF_WHY,
    },
];

/// The reviewed known certificates of the built-in log whose trust root this is (none for any
/// other root, so a custom log never inherits them).
pub fn known_certs(trust_root: &str) -> &'static [crate::cert::KnownCert] {
    if Log::Dev
        .trust_root()
        .is_some_and(|r| r.eq_ignore_ascii_case(trust_root.trim()))
    {
        DEV_KNOWN_CERTS
    } else {
        &[]
    }
}

/// At most this many entries are fetched (a bound, far above any real log).
pub const MAX_ENTRIES: u64 = 100_000;

/// The default cache: `$XDG_CACHE_HOME/caphub/releaselog-<log>`, else `~/.cache/caphub/…`.
pub fn default_cache_dir(log: Log) -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })?;
    Some(
        base.join("caphub")
            .join(format!("releaselog-{}", log.name())),
    )
}

/// Why a fetch failed: `Regressed` is a refusal (the public log lost or changed entries since the
/// last fetch into this cache: a log only grows), anything else means it could not run.
#[derive(Debug)]
pub enum SyncError {
    Regressed(String),
    Failed(String),
}

impl From<String> for SyncError {
    fn from(m: String) -> Self {
        SyncError::Failed(m)
    }
}

impl From<&str> for SyncError {
    fn from(m: &str) -> Self {
        SyncError::Failed(m.into())
    }
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncError::Regressed(m) | SyncError::Failed(m) => f.write_str(m),
        }
    }
}

/// key -> checksum of the previous fetch into `dir`, if any (a cache it cannot read counts as none:
/// the new fetch is checked in full anyway).
fn previous(dir: &Path) -> std::collections::BTreeMap<String, String> {
    std::fs::read(dir.join("index.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<serde_json::Value>>(&b).ok())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            Some((
                r["key"].as_str()?.to_string(),
                r["checksum_sha256"].as_str()?.to_string(),
            ))
        })
        .collect()
}

/// What one anonymous GET of `entries/<n>.json` means for the walk.
#[derive(Debug, PartialEq, Eq)]
enum EntryStatus {
    /// 200: an object to check and keep.
    Entry,
    /// 404 (NoSuchKey): the log ends here, the only way it ends.
    End,
    /// Anything else, 403 included: nothing can be concluded (exit 2, could not run).
    CouldNotRun(String),
}

/// Confirmed on the staging bucket (a missing `entries/`
/// key answers 404 anonymously, a refused read 403): the log ends ONLY on 404. A 403 mid-walk is a
/// refused read, never the end, so a log cut short by refused reads is not reported as complete.
fn entry_status(status: u16) -> EntryStatus {
    match status {
        200 => EntryStatus::Entry,
        404 => EntryStatus::End,
        403 => EntryStatus::CouldNotRun(
            "HTTP 403: the read was refused, so the end of the log is not proven (only 404 ends it)"
                .into(),
        ),
        s => EntryStatus::CouldNotRun(format!("HTTP status {s}")),
    }
}

/// Fetches the log at `bucket_url` into `dir` (entries/ and index.json, written last) and returns
/// the number of entries. The walk ends only on a 404 for the next key ([`entry_status`]); a
/// refused read (403) or any other failure is "could not run". Every body must match the checksum
/// S3 reports for it, and the log must not be shorter than, or differ in any entry from, the
/// previous fetch into the same cache (it never goes backwards across runs).
pub fn sync(bucket_url: &str, dir: &Path, timeout: Duration) -> Result<u64, SyncError> {
    sync_inner(bucket_url, dir, timeout, &previous(dir))
}

fn sync_inner(
    bucket_url: &str,
    dir: &Path,
    timeout: Duration,
    prev: &std::collections::BTreeMap<String, String>,
) -> Result<u64, SyncError> {
    let ep = Endpoint::parse(bucket_url).map_err(|e| e.to_string())?;
    let cfg = client_config().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(dir.join("entries")).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut rows = Vec::new();
    let mut n = 1u64;
    loop {
        if n > MAX_ENTRIES {
            return Err(SyncError::Failed(format!(
                "more than {MAX_ENTRIES} entries"
            )));
        }
        let key = format!("entries/{n:012}.json");
        let (status, headers, body) = request(
            &ep,
            &cfg,
            &format!("/{key}"),
            "x-amz-checksum-mode: ENABLED\r\n",
            timeout,
            pb_releaselog::MAX_OBJECT_BYTES + 64 * 1024,
        )
        .map_err(|e| format!("{key}: {e}"))?;
        match entry_status(status) {
            EntryStatus::End => break,
            EntryStatus::Entry => {}
            EntryStatus::CouldNotRun(why) => {
                return Err(SyncError::Failed(format!("{key}: {why}")));
            }
        }
        if body.len() > pb_releaselog::MAX_OBJECT_BYTES {
            return Err(SyncError::Failed(format!(
                "{key}: larger than an entry may be"
            )));
        }
        let h = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
                .ok_or_else(|| format!("{key}: no {name} header"))
        };
        let checksum = h("x-amz-checksum-sha256")?;
        if prev.get(&key).is_some_and(|p| p != checksum) {
            return Err(SyncError::Regressed(format!(
                "{key} differs from the previous fetch into this cache (published entries never change)"
            )));
        }
        let checksum_type = h("x-amz-checksum-type")?;
        let stored_at = http_date_ms(h("last-modified")?)
            .ok_or_else(|| format!("{key}: unreadable Last-Modified"))?;
        let got = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&body));
        if got != checksum {
            return Err(SyncError::Failed(format!(
                "{key}: the body does not match S3's checksum"
            )));
        }
        let path = dir.join(&key);
        let tmp = dir.join(format!("{key}.tmp"));
        std::fs::write(&tmp, &body).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))?;
        rows.push(serde_json::json!({
            "key": key,
            "stored_at": stored_at,
            "checksum_sha256": checksum,
            "checksum_type": checksum_type,
        }));
        n += 1;
    }
    if (rows.len()) < prev.len() {
        return Err(SyncError::Regressed(format!(
            "the log now has {} entries, the previous fetch into this cache had {} (a log only grows; reads refused?)",
            rows.len(),
            prev.len()
        )));
    }
    if rows.is_empty() {
        return Err("the log has no entries (or the bucket is not reachable anonymously)".into());
    }
    let idx = dir.join("index.json");
    let tmp = dir.join("index.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(&rows).map_err(|e| e.to_string())?)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &idx).map_err(|e| format!("{}: {e}", idx.display()))?;
    Ok(rows.len() as u64)
}

/// Mirrors `attestations/<pcr0>.json` (archived attestations, one per activated box version) for
/// `pcr0s` into `dir/attestations/`. A missing one (403/404) removes any stale local copy, so the
/// cache holds what the bucket holds. Nothing here is trusted: `cert::archived_keys` re-verifies
/// every file. Returns one note per file it could not fetch.
pub fn fetch_attestations(
    bucket_url: &str,
    dir: &Path,
    pcr0s: &[String],
    timeout: Duration,
) -> Vec<String> {
    let mut notes = Vec::new();
    let (ep, cfg) = match (Endpoint::parse(bucket_url), client_config()) {
        (Ok(e), Ok(c)) => (e, c),
        (Err(e), _) | (_, Err(e)) => return vec![e.to_string()],
    };
    let adir = dir.join("attestations");
    if let Err(e) = std::fs::create_dir_all(&adir) {
        return vec![format!("{}: {e}", adir.display())];
    }
    for p in pcr0s {
        if p.len() != 96 || !p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            continue;
        }
        let key = format!("attestations/{p}.json");
        let path = dir.join(&key);
        match request(
            &ep,
            &cfg,
            &format!("/{key}"),
            "",
            timeout,
            crate::cert::MAX_ARCHIVED_ATTESTATION as usize + 64 * 1024,
        ) {
            Ok((200, _, body)) => {
                let tmp = dir.join(format!("{key}.tmp"));
                if let Err(e) =
                    std::fs::write(&tmp, &body).and_then(|_| std::fs::rename(&tmp, &path))
                {
                    notes.push(format!("{key}: {e}"));
                }
            }
            Ok((403 | 404, _, _)) => {
                let _ = std::fs::remove_file(&path);
            }
            Ok((s, _, _)) => notes.push(format!("{key}: HTTP status {s}")),
            Err(e) => notes.push(format!("{key}: {e}")),
        }
    }
    notes
}

/// RFC 7231 IMF-fixdate ("Tue, 08 Dec 2026 10:11:12 GMT") as Unix milliseconds.
pub fn http_date_ms(s: &str) -> Option<i64> {
    let p: Vec<&str> = s.split(' ').collect();
    if p.len() != 6 || p[5] != "GMT" || p[0].len() != 4 || !p[0].ends_with(',') {
        return None;
    }
    let day: i64 = p[1].parse().ok().filter(|d| (1..=31).contains(d))?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == p[2])? as i64
        + 1;
    let year: i64 = p[3].parse().ok().filter(|y| (1970..=9999).contains(y))?;
    let t: Vec<i64> = p[4]
        .split(':')
        .map(|x| x.parse().ok())
        .collect::<Option<_>>()?;
    if t.len() != 3 || t[0] > 23 || t[1] > 59 || t[2] > 60 || t.iter().any(|x| *x < 0) {
        return None;
    }
    // Days from 1970-01-01 (Howard Hinnant's days_from_civil).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + t[0]) * 60 + t[1]) * 60_000 + t[2] * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_dates() {
        assert_eq!(http_date_ms("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        // 2026-12-08T10:11:12Z
        assert_eq!(
            http_date_ms("Tue, 08 Dec 2026 10:11:12 GMT"),
            Some(1_796_724_672_000)
        );
        assert_eq!(
            http_date_ms("Thu, 29 Feb 2024 23:59:59 GMT"),
            Some(1_709_251_199_000)
        );
        for bad in [
            "",
            "Tue, 08 Dec 2026 10:11:12 UTC",
            "Tue 08 Dec 2026 10:11:12 GMT",
            "Tue, 08 Foo 2026 10:11:12 GMT",
            "Tue, 32 Dec 2026 10:11:12 GMT",
            "Tue, 08 Dec 2026 24:00:00 GMT",
            "Tue, 08 Dec 2026 10:11 GMT",
        ] {
            assert_eq!(http_date_ms(bad), None, "{bad:?}");
        }
    }

    /// Anchor: 404 at n+1 is the clean end; negative, 403 mid-log is "could not
    /// run" (exit 2), never the end; any other status too.
    #[test]
    fn formats_73d2905_the_log_ends_only_on_404() {
        assert_eq!(entry_status(200), EntryStatus::Entry);
        assert_eq!(entry_status(404), EntryStatus::End);
        match entry_status(403) {
            EntryStatus::CouldNotRun(w) => {
                assert!(w.contains("403") && w.contains("only 404"), "{w}")
            }
            other => panic!("403 must not end the log: {other:?}"),
        }
        for s in [0, 204, 301, 400, 401, 410, 429, 500, 503] {
            assert!(
                matches!(entry_status(s), EntryStatus::CouldNotRun(_)),
                "{s}"
            );
        }
    }

    #[test]
    fn built_in_logs() {
        assert_eq!(Log::Dev.trust_root().map(str::len), Some(64));
        assert!(Log::Dev.bucket_url().unwrap().starts_with("https://"));
        // No production log is built in: plain verify refuses --log prod rather than guess.
        assert_eq!(Log::Prod.trust_root(), None);
        assert_eq!(Log::Prod.bucket_url(), None);
    }

    /// Only the two public logs exist.
    #[test]
    fn only_the_public_logs_exist() {
        use clap::ValueEnum;
        assert_eq!(Log::value_variants(), &[Log::Dev, Log::Prod]);
    }
}
