//! A small S3 client for the release-log bucket:
//! ListObjectVersions, GetObject of one version with checksum mode on, and PutObject only-if-new
//! with a SHA-256 checksum. SigV4 by aws-sigv4, HTTPS by ureq over the workspace's rustls +
//! aws-lc-rs.
//!
//! - HTTPS only (plain HTTP only when the config says so, for the local stack); no redirects, no
//!   proxy from the environment. Endpoint, region and bucket come from configuration only.
//! - Every body is read through a cap. An object over 1 MiB is read up to the cap and is a no-op
//!   for readers, never a pause.
//! - The listing is requested URL-encoded (`encoding-type=url`) and read as XML events: no DTD,
//!   only the predefined entities and character references, keys never trimmed. A reply that is
//!   not a well-formed `ListVersionsResult` for the requested prefix, a row without a version id,
//!   or paging markers that do not advance is an `Err`: the caller pauses. Nothing in an answer
//!   is ever taken for the end of the log except a real, complete listing.
//! - Every `Err` (`Transient` or `Fatal`) means "not now" to a reader: pause, never end of log.
//! - Credentials come from the caller (environment or a Roles Anywhere session) and are never
//!   printed; anonymous requests are allowed for public reads.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    sign, PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings,
    UriPathNormalizationMode,
};
use aws_sigv4::sign::v4;
use pb_formats::UnixMillis;
use pb_releaselog::StoredEntry;
use quick_xml::events::Event;
use zeroize::Zeroizing;

use crate::rules::{self, Fetched, IndexRow, KeyListing, READ_CAP};

/// Largest listing page read (S3 pages hold at most 1000 entries).
pub const MAX_LIST_PAGE_BYTES: u64 = 16 << 20;
/// Largest error body read (for its code).
const MAX_ERROR_BODY: u64 = 64 << 10;
/// Deepest XML nesting accepted in a listing (S3 uses 3).
const MAX_XML_DEPTH: usize = 8;
/// Attempts per request on transient failures.
const MAX_ATTEMPTS: u32 = 5;

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum S3Error {
    /// Retry later (network, 5xx, throttling, a truncated or unreadable answer).
    #[error("S3 unavailable: {0}")]
    Transient(String),
    /// The request cannot succeed as configured (403, no such bucket, bad configuration).
    /// Readers pause on this too: it is never an end of log.
    #[error("S3 refused: {0}")]
    Fatal(String),
}

/// How the bucket appears in URLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Addressing {
    /// `https://<bucket>.<endpoint host>/<key>` (AWS).
    VirtualHost,
    /// `https://<endpoint host>/<bucket>/<key>` (the local stack is path-style only).
    Path,
}

/// SigV4 credentials. Never printed.
#[derive(Clone)]
pub struct Creds {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Creds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Creds(** redacted **)")
    }
}

impl Creds {
    /// `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and optional `AWS_SESSION_TOKEN`.
    pub fn from_env() -> Option<Self> {
        let id = std::env::var("AWS_ACCESS_KEY_ID")
            .ok()
            .filter(|s| !s.is_empty())?;
        let secret = std::env::var("AWS_SECRET_ACCESS_KEY")
            .ok()
            .filter(|s| !s.is_empty())?;
        let token = std::env::var("AWS_SESSION_TOKEN")
            .ok()
            .filter(|s| !s.is_empty());
        Some(Creds {
            access_key_id: id,
            secret_access_key: Zeroizing::new(secret),
            session_token: token.map(Zeroizing::new),
        })
    }
}

#[derive(Debug, Clone)]
pub struct S3Config {
    /// `https://s3.eu-central-1.amazonaws.com`, or the local stack's `http://aws:4566`.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub addressing: Addressing,
    /// Allow an `http://` endpoint (the local stack only).
    pub allow_plain_http: bool,
    /// None = anonymous (public reads).
    pub creds: Option<Creds>,
    /// Per-request timeout.
    pub timeout: Duration,
    /// Total time one request (one listing page, one GET, one PUT) may take, retries included.
    /// A listing has no overall cap: readers page through every version of a key, and
    /// strictly advancing markers guarantee it ends.
    pub deadline: Duration,
    /// First retry delay; doubles per attempt.
    pub backoff: Duration,
    /// Rows per listing page (S3 caps it at 1000).
    pub page_size: u32,
}

impl S3Config {
    pub fn new(endpoint: &str, region: &str, bucket: &str) -> Self {
        S3Config {
            endpoint: endpoint.into(),
            region: region.into(),
            bucket: bucket.into(),
            addressing: Addressing::VirtualHost,
            allow_plain_http: false,
            creds: None,
            timeout: Duration::from_secs(20),
            deadline: Duration::from_secs(300),
            backoff: Duration::from_millis(200),
            page_size: 1000,
        }
    }
}

/// What an only-if-new PUT found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Put {
    Created,
    /// The key already holds exactly these bytes (an earlier attempt landed): success.
    AlreadySame,
    /// The key holds other bytes: never a success; the caller moves on (and may alarm).
    Conflict,
}

pub struct S3Client {
    cfg: S3Config,
    /// `scheme://host[:port]` of the requests.
    base: String,
    host: String,
    agent: ureq::Agent,
}

fn fatal(m: impl Into<String>) -> S3Error {
    S3Error::Fatal(m.into())
}

fn transient(m: impl Into<String>) -> S3Error {
    S3Error::Transient(m.into())
}

/// RFC 3986 unreserved characters stay; everything else is percent-encoded (S3 key and query
/// encoding; `/` kept in paths).
fn encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || (keep_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decodes a value S3 returned with `encoding-type=url` (`%XX`, and `+` for a space).
fn url_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = s.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Parses `2026-01-02T03:04:05.678Z` (S3's LastModified) to Unix ms. Impossible dates fail.
pub fn parse_s3_time(s: &str) -> Option<UnixMillis> {
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || !s.ends_with('Z')
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| {
        let t = s.get(r)?;
        if t.bytes().all(|c| c.is_ascii_digit()) {
            t.parse::<i64>().ok()
        } else {
            None
        }
    };
    let (y, mo, d, h, mi, se) = (
        n(0..4)?,
        n(5..7)?,
        n(8..10)?,
        n(11..13)?,
        n(14..16)?,
        n(17..19)?,
    );
    let ms = match &s[19..s.len() - 1] {
        "" => 0,
        f if f.starts_with('.')
            && f.len() >= 2
            && f.len() <= 10
            && f[1..].bytes().all(|c| c.is_ascii_digit()) =>
        {
            let padded = format!("{:0<3}", &f[1..]);
            padded[..3].parse::<i64>().ok()?
        }
        _ => return None,
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if d < 1 || d > days_in || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + h) * 60 + mi) * 60_000 + se * 1000 + ms)
}

/// One page of ListObjectVersions.
#[derive(Debug, Default, PartialEq)]
pub struct ListPage {
    /// Versions and delete markers in the order S3 listed them.
    pub rows: Vec<IndexRow>,
    /// Object size of each version row (same order as `rows`; None for markers).
    pub sizes: Vec<Option<u64>>,
    pub truncated: bool,
    pub next_key_marker: Option<String>,
    pub next_version_id_marker: Option<String>,
}

/// An XML general reference: only the five predefined entities and character references (decimal
/// or hex), never a custom one.
fn xml_ref(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        n => {
            let code = if let Some(h) = n.strip_prefix("#x") {
                u32::from_str_radix(h, 16).ok()
            } else if let Some(d) = n.strip_prefix('#') {
                d.parse::<u32>().ok()
            } else {
                None
            };
            code.and_then(char::from_u32)
        }
    }
}

/// One ListObjectsV2 page (`encoding-type=url`): its keys (decoded; every one must start with
/// `prefix`) and the next continuation token when truncated. Fails closed on anything odd.
pub fn parse_list_v2(xml: &[u8], prefix: &str) -> Result<(Vec<String>, Option<String>), S3Error> {
    let bad = |m: &str| transient(format!("unreadable listing: {m}"));
    let mut r = quick_xml::Reader::from_reader(xml);
    let (mut path, mut keys, mut text) = (Vec::<String>::new(), Vec::new(), String::new());
    let (mut truncated, mut next, mut encoding) = (None, None, None);
    let mut buf = Vec::new();
    loop {
        match r.read_event_into(&mut buf).map_err(|_| bad("XML"))? {
            Event::DocType(_) => return Err(bad("a DTD is not allowed")),
            Event::Start(e) => {
                let name =
                    String::from_utf8(e.local_name().as_ref().to_vec()).map_err(|_| bad("name"))?;
                if path.is_empty() && name != "ListBucketResult" {
                    return Err(bad("not a ListBucketResult"));
                }
                path.push(name);
                if path.len() > MAX_XML_DEPTH {
                    return Err(bad("too deep"));
                }
                text.clear();
            }
            Event::Text(t) => text.push_str(&t.decode().map_err(|_| bad("text"))?),
            // S3 escapes ETags as &quot;…&quot;: the predefined entities and character references
            // are decoded; any other entity fails the page.
            Event::GeneralRef(g) => text.push(
                std::str::from_utf8(&g)
                    .ok()
                    .and_then(xml_ref)
                    .ok_or_else(|| bad("an unknown entity"))?,
            ),
            Event::End(_) => {
                let p: Vec<&str> = path.iter().map(String::as_str).collect();
                match p.as_slice() {
                    ["ListBucketResult", "Contents", "Key"] => keys.push(text.clone()),
                    ["ListBucketResult", "IsTruncated"] => truncated = Some(text == "true"),
                    ["ListBucketResult", "NextContinuationToken"] => next = Some(text.clone()),
                    ["ListBucketResult", "EncodingType"] => encoding = Some(text.clone()),
                    _ => {}
                }
                path.pop();
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    if encoding.as_deref() != Some("url") {
        return Err(bad("keys are not url-encoded"));
    }
    let keys = keys
        .iter()
        .map(|k| url_decode(k).ok_or_else(|| bad("key encoding")))
        .collect::<Result<Vec<_>, _>>()?;
    if keys.iter().any(|k| !k.starts_with(prefix)) {
        return Err(bad("a key outside the prefix"));
    }
    match truncated {
        Some(true) => Ok((
            keys,
            Some(next.ok_or_else(|| bad("truncated without a token"))?),
        )),
        Some(false) => Ok((keys, None)),
        None => Err(bad("no IsTruncated")),
    }
}

/// Parses one URL-encoded ListVersionsResult page for `prefix`. Anything else (another root, a
/// missing or odd IsTruncated, no `url` encoding echo, a prefix other than the one requested, a
/// row without key, version id or time, a key outside the prefix, a DTD) fails the page.
pub fn parse_list_page(xml: &[u8], prefix: &str) -> Result<ListPage, S3Error> {
    let bad = |m: &str| transient(format!("unreadable listing: {m}"));
    let mut r = quick_xml::Reader::from_reader(xml);
    let mut page = ListPage::default();
    let mut path: Vec<String> = Vec::new();
    let mut cur: Option<(bool, BTreeMap<String, String>)> = None;
    let mut text = String::new();
    let mut root_seen = false;
    let (mut truncated, mut encoding, mut echoed_prefix) = (None, None, None);
    let mut buf = Vec::new();
    loop {
        match r.read_event_into(&mut buf).map_err(|_| bad("XML"))? {
            Event::DocType(_) => return Err(bad("a DTD is not allowed")),
            Event::Start(e) => {
                let name =
                    String::from_utf8(e.local_name().as_ref().to_vec()).map_err(|_| bad("name"))?;
                if path.is_empty() {
                    if root_seen || name != "ListVersionsResult" {
                        return Err(bad("not a ListVersionsResult"));
                    }
                    root_seen = true;
                }
                if path.len() >= MAX_XML_DEPTH {
                    return Err(bad("nested too deep"));
                }
                if path.len() == 1 && (name == "Version" || name == "DeleteMarker") {
                    cur = Some((name == "DeleteMarker", BTreeMap::new()));
                }
                path.push(name);
                text.clear();
            }
            Event::Empty(e) => {
                // <KeyMarker/> and the like: an empty value.
                if path.is_empty() {
                    return Err(bad("not a ListVersionsResult"));
                }
                let name =
                    String::from_utf8(e.local_name().as_ref().to_vec()).map_err(|_| bad("name"))?;
                if path.len() == 2 {
                    if let Some((_, f)) = cur.as_mut() {
                        f.insert(name, String::new());
                    }
                }
            }
            Event::Text(t) => text.push_str(&t.decode().map_err(|_| bad("text"))?),
            Event::CData(c) => text.push_str(std::str::from_utf8(&c).map_err(|_| bad("text"))?),
            Event::GeneralRef(g) => text.push(
                std::str::from_utf8(&g)
                    .ok()
                    .and_then(xml_ref)
                    .ok_or_else(|| bad("an unknown entity"))?,
            ),
            Event::End(_) => {
                let name = path.pop().unwrap_or_default();
                let value = std::mem::take(&mut text);
                match (path.len(), name.as_str()) {
                    (2, field) => {
                        if let Some((_, f)) = cur.as_mut() {
                            f.insert(field.to_string(), value);
                        }
                    }
                    (1, "IsTruncated") => {
                        truncated = Some(match value.as_str() {
                            "true" => true,
                            "false" => false,
                            _ => return Err(bad("IsTruncated is not true or false")),
                        })
                    }
                    (1, "EncodingType") => encoding = Some(value),
                    (1, "Prefix") => {
                        echoed_prefix = Some(url_decode(&value).ok_or_else(|| bad("prefix"))?)
                    }
                    (1, "NextKeyMarker") => {
                        page.next_key_marker =
                            Some(url_decode(&value).ok_or_else(|| bad("marker"))?)
                    }
                    (1, "NextVersionIdMarker") => page.next_version_id_marker = Some(value),
                    (1, "Version" | "DeleteMarker") => {
                        let (marker, f) = cur.take().ok_or_else(|| bad("row"))?;
                        let key = f
                            .get("Key")
                            .and_then(|k| url_decode(k))
                            .ok_or_else(|| bad("row without a key"))?;
                        if !key.starts_with(prefix) {
                            return Err(bad("a row outside the requested prefix"));
                        }
                        let version_id = f
                            .get("VersionId")
                            .filter(|v| !v.is_empty())
                            .cloned()
                            .ok_or_else(|| bad("row without a version id"))?;
                        let stored_at = f
                            .get("LastModified")
                            .and_then(|t| parse_s3_time(t))
                            .ok_or_else(|| bad("row without a time"))?;
                        page.sizes.push(if marker {
                            None
                        } else {
                            f.get("Size").and_then(|s| s.parse().ok())
                        });
                        page.rows.push(IndexRow {
                            key,
                            stored_at,
                            is_delete_marker: marker,
                            version_id: Some(version_id),
                            // The listing names algorithms, not values: values come with the GET.
                            checksum_sha256: None,
                            checksum_type: None,
                        });
                    }
                    _ => {}
                }
            }
            Event::Eof => {
                if !path.is_empty() {
                    return Err(bad("the document ends early"));
                }
                break;
            }
            _ => {}
        }
        buf.clear();
    }
    if !root_seen {
        return Err(bad("not a ListVersionsResult"));
    }
    page.truncated = truncated.ok_or_else(|| bad("no IsTruncated"))?;
    if encoding.as_deref() != Some("url") {
        return Err(bad("the listing is not URL-encoded"));
    }
    if echoed_prefix.as_deref() != Some(prefix) {
        return Err(bad("the listing is for another prefix"));
    }
    Ok(page)
}

impl S3Client {
    pub fn new(cfg: S3Config) -> Result<Self, S3Error> {
        let (scheme, rest) = cfg
            .endpoint
            .split_once("://")
            .ok_or_else(|| fatal("endpoint needs a scheme"))?;
        match scheme {
            "https" => {}
            "http" if cfg.allow_plain_http => {}
            _ => return Err(fatal("the endpoint must be https://")),
        }
        let host = rest.trim_end_matches('/');
        let host_ok = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
            && !host.starts_with('.');
        if !host_ok {
            return Err(fatal(
                "the endpoint must be scheme://host[:port] and nothing else",
            ));
        }
        let bucket_ok = (3..=63).contains(&cfg.bucket.len())
            && cfg
                .bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        if !bucket_ok {
            return Err(fatal("not an S3 bucket name"));
        }
        if cfg.region.is_empty()
            || !cfg
                .region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(fatal("not an AWS region"));
        }
        if !(1..=1000).contains(&cfg.page_size) {
            return Err(fatal("page size must be 1..=1000"));
        }
        let host = match cfg.addressing {
            Addressing::VirtualHost => format!("{}.{host}", cfg.bucket),
            Addressing::Path => host.to_string(),
        };
        let base = format!("{scheme}://{host}");
        let roots = rustls_native_certs::load_native_certs();
        let certs: Vec<ureq::tls::Certificate<'static>> = roots
            .certs
            .iter()
            .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
            .collect();
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)))
            .build();
        let config = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None)
            .https_only(!cfg.allow_plain_http)
            .timeout_global(Some(cfg.timeout))
            .build();
        let agent = crate::http_agent::new_agent(config);
        Ok(S3Client {
            cfg,
            base,
            host,
            agent,
        })
    }

    /// The URL path (already encoded) for a key, or the bucket root.
    fn path(&self, key: Option<&str>) -> String {
        let k = key.map(|k| encode(k, true)).unwrap_or_default();
        match self.cfg.addressing {
            Addressing::VirtualHost => format!("/{k}"),
            Addressing::Path => format!("/{}/{k}", self.cfg.bucket),
        }
    }

    /// Signed headers for one request (none when anonymous).
    fn sign_headers(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<Vec<(String, String)>, S3Error> {
        let Some(c) = &self.cfg.creds else {
            return Ok(Vec::new());
        };
        let identity = Credentials::new(
            c.access_key_id.clone(),
            c.secret_access_key.to_string(),
            c.session_token.as_ref().map(|t| t.to_string()),
            None,
            "caphub-s3",
        )
        .into();
        let mut settings = SigningSettings::default();
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.cfg.region)
            .name("s3")
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|e| fatal(format!("signing: {e}")))?
            .into();
        let mut all: Vec<(&str, &str)> = vec![("host", self.host.as_str())];
        all.extend(headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let signable =
            SignableRequest::new(method, url, all.into_iter(), SignableBody::Bytes(body))
                .map_err(|e| fatal(format!("signing: {e}")))?;
        let (instructions, _) = sign(signable, &params)
            .map_err(|e| fatal(format!("signing: {e}")))?
            .into_parts();
        Ok(instructions
            .headers()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect())
    }

    /// One request with bounded retries on transient failures, until `until`. Returns
    /// (status, headers, body read up to `body_cap` + 1 bytes).
    fn request(
        &self,
        method: &str,
        path_query: &str,
        headers: &[(String, String)],
        body: &[u8],
        body_cap: u64,
        until: Instant,
    ) -> Result<Answer, S3Error> {
        let mut attempt = 0u32;
        loop {
            if Instant::now() >= until {
                return Err(transient("the operation ran out of time"));
            }
            attempt += 1;
            let r = self.request_once(method, path_query, headers, body, body_cap);
            let retry = match &r {
                Err(S3Error::Transient(_)) => true,
                Ok((s, _, _)) => matches!(*s, 429 | 500 | 502 | 503 | 504),
                Err(S3Error::Fatal(_)) => false,
            };
            if !retry || attempt >= MAX_ATTEMPTS {
                return r;
            }
            let wait = self.cfg.backoff.saturating_mul(1 << attempt.min(5));
            if Instant::now() + wait >= until {
                return r;
            }
            std::thread::sleep(wait);
        }
    }

    fn request_once(
        &self,
        method: &str,
        path_query: &str,
        headers: &[(String, String)],
        body: &[u8],
        body_cap: u64,
    ) -> Result<Answer, S3Error> {
        let url = format!("{}{path_query}", self.base);
        let signed = self.sign_headers(method, &url, headers, body)?;
        let net = |e: ureq::Error| transient(format!("{method} failed: {e}"));
        let mut resp = match method {
            "GET" => {
                let mut rq = self.agent.get(&url);
                for (k, v) in headers.iter().chain(&signed) {
                    rq = rq.header(k.as_str(), v.as_str());
                }
                rq.call().map_err(net)?
            }
            "PUT" => {
                let mut rq = self.agent.put(&url);
                for (k, v) in headers.iter().chain(&signed) {
                    rq = rq.header(k.as_str(), v.as_str());
                }
                rq.send(body).map_err(net)?
            }
            _ => return Err(fatal("unsupported method")),
        };
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return Err(fatal(format!(
                "HTTP {status}: redirects are not followed (check the endpoint and region)"
            )));
        }
        let hs = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_ascii_lowercase(), v.to_string()))
            })
            .collect();
        // Read at most cap + 1 bytes (over the cap is visible to the caller, never an error).
        let cap = if status < 300 {
            body_cap
        } else {
            MAX_ERROR_BODY
        };
        let mut bytes = Vec::new();
        resp.body_mut()
            .with_config()
            .limit(u64::MAX)
            .reader()
            .take(cap + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| transient(format!("reading the answer: {e}")))?;
        Ok((status, hs, bytes))
    }

    fn error_for(status: u16, body: &[u8]) -> S3Error {
        let code = std::str::from_utf8(body)
            .ok()
            .and_then(|s| s.split("<Code>").nth(1))
            .and_then(|s| s.split("</Code>").next())
            .unwrap_or("")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(64)
            .collect::<String>();
        match status {
            400..=499 if status != 408 && status != 429 => fatal(format!("HTTP {status} {code}")),
            _ => transient(format!("HTTP {status} {code}")),
        }
    }

    /// Every version and delete marker under `entries/`, in S3's listing order, to the end.
    pub fn list_entry_versions(&self) -> Result<Vec<IndexRow>, S3Error> {
        Ok(self.list_versions("entries/", None)?.0)
    }

    /// Every version and delete marker whose key starts with `prefix`, to the end, with each
    /// version's listed size. With `only_key`, stops at the first row of any other key (S3 lists
    /// keys in byte order and the exact key sorts first under its own prefix).
    fn list_versions(
        &self,
        prefix: &str,
        only_key: Option<&str>,
    ) -> Result<(Vec<IndexRow>, Vec<Option<u64>>), S3Error> {
        let (mut rows, mut sizes) = (Vec::new(), Vec::new());
        let mut markers: Option<(String, Option<String>)> = None;
        // No page cap and no overall deadline (every version, no pause); markers must
        // strictly advance, so this ends. Each page has its own deadline.
        loop {
            let until = Instant::now() + self.cfg.deadline;
            let mut q = format!(
                "?encoding-type=url&max-keys={}&prefix={}&versions=",
                self.cfg.page_size,
                encode(prefix, false)
            );
            if let Some((k, v)) = &markers {
                q.push_str(&format!("&key-marker={}", encode(k, false)));
                if let Some(v) = v {
                    q.push_str(&format!("&version-id-marker={}", encode(v, false)));
                }
            }
            let (status, _, body) = self.request(
                "GET",
                &format!("{}{q}", self.path(None)),
                &[],
                &[],
                MAX_LIST_PAGE_BYTES,
                until,
            )?;
            if status != 200 {
                return Err(Self::error_for(status, &body));
            }
            if body.len() as u64 > MAX_LIST_PAGE_BYTES {
                return Err(transient("a listing page is too large"));
            }
            let page = parse_list_page(&body, prefix)?;
            for (r, s) in page.rows.into_iter().zip(page.sizes) {
                if only_key.is_some_and(|k| r.key != k) {
                    return Ok((rows, sizes));
                }
                rows.push(r);
                sizes.push(s);
            }
            if !page.truncated {
                return Ok((rows, sizes));
            }
            let next = match page.next_key_marker {
                Some(k) if !k.is_empty() => {
                    (k, page.next_version_id_marker.filter(|v| !v.is_empty()))
                }
                _ => return Err(transient("a truncated listing without a next marker")),
            };
            // Markers must move forward: never the same place twice, never backwards.
            if let Some(prev) = &markers {
                let forward =
                    next.0 > prev.0 || (next.0 == prev.0 && next.1.is_some() && next.1 != prev.1);
                if !forward {
                    return Err(transient("the listing does not advance"));
                }
            }
            markers = Some(next);
        }
    }

    /// One object version, with checksum mode on. The answer must be that exact version. An
    /// object over 1 MiB comes back cut at READ_CAP bytes: readers take it as a no-op.
    pub fn get_version(&self, key: &str, version_id: &str) -> Result<Fetched, String> {
        let until = Instant::now() + self.cfg.deadline;
        let q = format!("?versionId={}", encode(version_id, false));
        let headers = vec![("x-amz-checksum-mode".to_string(), "ENABLED".to_string())];
        let (status, hs, mut bytes) = self
            .request(
                "GET",
                &format!("{}{q}", self.path(Some(key))),
                &headers,
                &[],
                READ_CAP as u64,
                until,
            )
            .map_err(|e| e.to_string())?;
        if status != 200 {
            return Err(Self::error_for(status, &bytes).to_string());
        }
        if hs.get("x-amz-version-id").map(String::as_str) != Some(version_id) {
            return Err("the answer is not the requested version".into());
        }
        bytes.truncate(READ_CAP);
        Ok(Fetched {
            bytes,
            checksum_sha256: hs.get("x-amz-checksum-sha256").cloned(),
            checksum_type: hs.get("x-amz-checksum-type").cloned(),
        })
    }

    fn entry_from(&self, key: &str, l: &KeyListing, size: Option<u64>) -> StoredEntry {
        let oldest = match l.versions.first() {
            None => Err("no version".to_string()),
            // Listed as oversized: a no-op without downloading it.
            Some(_) if size.is_some_and(|s| s > pb_releaselog::MAX_OBJECT_BYTES as u64) => {
                Ok(Fetched {
                    bytes: vec![0; READ_CAP],
                    checksum_sha256: None,
                    checksum_type: None,
                })
            }
            Some(o) => match o.version_id.as_deref() {
                Some(v) => self.get_version(key, v),
                None => Err("a listed version without a version id".to_string()),
            },
        };
        rules::stored_entry_from(key, l, oldest)
    }

    /// The listed size of the oldest version of each key (listing order is newest first).
    fn oldest_sizes(rows: &[IndexRow], sizes: &[Option<u64>]) -> BTreeMap<String, Option<u64>> {
        let mut m = BTreeMap::new();
        for (r, s) in rows.iter().zip(sizes) {
            if !r.is_delete_marker {
                m.insert(r.key.clone(), *s);
            }
        }
        m
    }

    /// The whole log as `StoredEntry` values, for `pb_releaselog::verify_log`.
    pub fn read_log(&self) -> Result<Vec<StoredEntry>, S3Error> {
        let (rows, sizes) = self.list_versions("entries/", None)?;
        let oldest = Self::oldest_sizes(&rows, &sizes);
        let grouped = rules::group_listed(rows).map_err(|e| transient(e.to_string()))?;
        Ok(grouped
            .iter()
            .map(|(k, l)| self.entry_from(k, l, oldest.get(k).copied().flatten()))
            .collect())
    }

    /// One key, as the incremental reader and the writer need it.
    pub fn stored_entry(&self, key: &str) -> Result<StoredEntry, S3Error> {
        if !rules::safe_key(key) {
            return Err(fatal("not an entries/ key"));
        }
        // The key itself as prefix, stopping at the first other key: junk keys that merely
        // extend this one cost nothing.
        let (rows, sizes) = self.list_versions(key, Some(key))?;
        let oldest = Self::oldest_sizes(&rows, &sizes);
        let grouped = rules::group_listed(rows).map_err(|e| transient(e.to_string()))?;
        let l = grouped.get(key).cloned().unwrap_or_default();
        Ok(self.entry_from(key, &l, oldest.get(key).copied().flatten()))
    }

    /// PUT only if the key holds no object version (`If-None-Match: *`), with the SHA-256
    /// checksum. On 412 the key is read back: the same bytes are a success, other bytes a conflict.
    pub fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<Put, S3Error> {
        if !rules::safe_key(key) {
            return Err(fatal("not an entries/ key"));
        }
        if bytes.len() > pb_releaselog::MAX_OBJECT_BYTES {
            return Err(fatal("larger than 1 MiB"));
        }
        let headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("if-none-match".to_string(), "*".to_string()),
            (
                "x-amz-checksum-sha256".to_string(),
                rules::s3_checksum_sha256(bytes),
            ),
        ];
        let until = Instant::now() + self.cfg.deadline;
        let (status, _, body) = self.request(
            "PUT",
            &self.path(Some(key)),
            &headers,
            bytes,
            MAX_ERROR_BODY,
            until,
        )?;
        match status {
            200 => Ok(Put::Created),
            // 412: an object exists; 409 ConditionalRequestConflict: a concurrent write won.
            412 | 409 => {
                let se = self.stored_entry(key)?;
                match se.bytes {
                    Ok(b) if b == bytes => Ok(Put::AlreadySame),
                    Ok(_) => Ok(Put::Conflict),
                    Err(e) => Err(transient(format!("cannot read back {key}: {e}"))),
                }
            }
            _ => Err(Self::error_for(status, &body)),
        }
    }

    /// create-only PUT of an archived attestation (`attestations/<pcr0>.json` only,
    /// never an entry key). On 412/409 the CURRENT version (what `caphub verify` reads) is compared:
    /// identical bytes are `AlreadySame`, anything else `Conflict`.
    pub fn put_attestation_if_absent(&self, key: &str, bytes: &[u8]) -> Result<Put, S3Error> {
        if !rules::is_attestation_key(key) {
            return Err(fatal("not an attestations/<pcr0>.json key"));
        }
        if bytes.len() > pb_releaselog::MAX_OBJECT_BYTES {
            return Err(fatal("larger than 1 MiB"));
        }
        let headers = vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("if-none-match".to_string(), "*".to_string()),
            (
                "x-amz-checksum-sha256".to_string(),
                rules::s3_checksum_sha256(bytes),
            ),
        ];
        let until = Instant::now() + self.cfg.deadline;
        let (status, _, body) = self.request(
            "PUT",
            &self.path(Some(key)),
            &headers,
            bytes,
            MAX_ERROR_BODY,
            until,
        )?;
        match status {
            200 => Ok(Put::Created),
            412 | 409 => {
                let (b, _) = self.get_object(key, pb_releaselog::MAX_OBJECT_BYTES as u64)?;
                Ok(if b == bytes {
                    Put::AlreadySame
                } else {
                    Put::Conflict
                })
            }
            _ => Err(Self::error_for(status, &body)),
        }
    }

    /// Every key under `prefix` (ListObjectsV2, current versions only, every page), in S3's byte
    /// order; more than `max_keys` is an error, never a silent cut.
    pub fn list_keys(&self, prefix: &str, max_keys: usize) -> Result<Vec<String>, S3Error> {
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let until = Instant::now() + self.cfg.deadline;
            let mut q = format!(
                "?encoding-type=url&list-type=2&max-keys={}&prefix={}",
                self.cfg.page_size,
                encode(prefix, false)
            );
            if let Some(t) = &token {
                q.push_str(&format!("&continuation-token={}", encode(t, false)));
            }
            let path = format!("{}{q}", self.path(None));
            let (status, _, body) =
                self.request("GET", &path, &[], &[], MAX_LIST_PAGE_BYTES, until)?;
            if status != 200 {
                return Err(Self::error_for(status, &body));
            }
            let (page, next) = parse_list_v2(&body, prefix)?;
            keys.extend(page);
            if keys.len() > max_keys {
                return Err(fatal(format!("more than {max_keys} keys under {prefix}")));
            }
            match next {
                // A token seen before (not only the last one) would loop: an error, never a pass.
                Some(t) if seen.insert(t.clone()) => token = Some(t),
                Some(_) => return Err(transient("the listing did not advance")),
                None => return Ok(keys),
            }
        }
    }

    /// One object's current version: its body (at most `cap` bytes, else an error) and its
    /// response headers, lowercased. Of `x-amz-meta-*`, only the CloudTrail digest signature
    /// headers are kept (see `http_agent`).
    pub fn get_object(
        &self,
        key: &str,
        cap: u64,
    ) -> Result<(Vec<u8>, BTreeMap<String, String>), S3Error> {
        let until = Instant::now() + self.cfg.deadline;
        let (status, headers, body) =
            self.request("GET", &self.path(Some(key)), &[], &[], cap, until)?;
        if status != 200 {
            return Err(Self::error_for(status, &body));
        }
        if body.len() as u64 > cap {
            return Err(fatal(format!("{key}: larger than {cap} bytes")));
        }
        Ok((body, headers))
    }
}

/// An HTTP answer: status, lower-cased headers, body (capped).
type Answer = (u16, BTreeMap<String, String>, Vec<u8>);

#[cfg(test)]
mod tests;
