//! Client tests: the parser, times and configuration offline, and the HTTP behaviour against an
//! in-process stub server that answers with scripted responses (no network, no mocking crate).

use super::*;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Mutex;

// ---------------------------------------------------------------- stub server

type Reply = (u16, Vec<(&'static str, String)>, Vec<u8>);

/// Serves `replies` in order (one per connection; `Connection: close`) and records each request
/// line. After the last reply it stops listening, so further requests fail to connect.
fn stub(replies: Vec<Reply>) -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    std::thread::spawn(move || {
        for (status, headers, body) in replies {
            let Ok((s, _)) = l.accept() else { return };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let mut record = line.trim_end().to_string();
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                record.push_str(&format!("\n{}", h.trim_end().to_ascii_lowercase()));
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            seen.lock().unwrap().push(record);
            let mut b = vec![0; len];
            std::io::Read::read_exact(&mut r, &mut b).unwrap();
            let mut w = s;
            let mut head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("\r\n");
            let _ = w.write_all(head.as_bytes());
            let _ = w.write_all(&body);
        }
    });
    (format!("http://{addr}"), log)
}

fn client(endpoint: &str) -> S3Client {
    let mut c = S3Config::new(endpoint, "eu-central-1", "bkt");
    c.addressing = Addressing::Path;
    c.allow_plain_http = true;
    c.backoff = Duration::from_millis(1);
    c.deadline = Duration::from_secs(10);
    S3Client::new(c).unwrap()
}

/// (url-encoded key, version id, delete marker, size)
type Row<'a> = (&'a str, &'a str, bool, u64);

fn listing(prefix: &str, rows: &[Row], truncated: bool, next: Option<(&str, &str)>) -> Vec<u8> {
    let mut x = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListVersionsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>bkt</Name><Prefix>{}</Prefix><EncodingType>url</EncodingType><IsTruncated>{truncated}</IsTruncated>",
        encode(prefix, true)
    );
    if let Some((k, v)) = next {
        x.push_str(&format!(
            "<NextKeyMarker>{k}</NextKeyMarker><NextVersionIdMarker>{v}</NextVersionIdMarker>"
        ));
    }
    for (k, v, marker, size) in rows {
        let el = if *marker { "DeleteMarker" } else { "Version" };
        x.push_str(&format!("<{el}><Key>{k}</Key><VersionId>{v}</VersionId><LastModified>2026-01-01T00:00:00.000Z</LastModified><Size>{size}</Size></{el}>"));
    }
    x.push_str("</ListVersionsResult>");
    x.into_bytes()
}

fn ok(body: Vec<u8>) -> Reply {
    (200, vec![], body)
}

fn object(vid: &str, body: &[u8]) -> Reply {
    (
        200,
        vec![
            ("x-amz-version-id", vid.into()),
            ("x-amz-checksum-sha256", rules::s3_checksum_sha256(body)),
            ("x-amz-checksum-type", "FULL_OBJECT".into()),
        ],
        body.to_vec(),
    )
}

const K: &str = "entries/000000000001.json";

// ---------------------------------------------------------------- parser, times, config

#[test]
fn s3_times() {
    assert_eq!(parse_s3_time("1970-01-01T00:00:00.000Z"), Some(0));
    assert_eq!(
        parse_s3_time("2026-01-01T00:00:00.000Z"),
        Some(1_767_225_600_000)
    );
    assert_eq!(
        parse_s3_time("2026-01-01T00:00:00Z"),
        Some(1_767_225_600_000)
    );
    assert_eq!(
        parse_s3_time("2024-02-29T12:34:56.789Z"),
        Some(1_709_210_096_789)
    );
    assert_eq!(
        parse_s3_time("2024-02-29T12:34:56.7Z"),
        Some(1_709_210_096_700)
    );
    for bad in [
        "",
        "2026-01-01",
        "2026-13-01T00:00:00Z",
        "2026-02-31T00:00:00Z",
        "2025-02-29T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-01-01T00:00:60Z",
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:00:00+01:00",
        "2026-01-01T00:00:00.x Z",
        "+026-01-01T00:00:00Z",
        "garbage-------------Z",
    ] {
        assert_eq!(parse_s3_time(bad), None, "{bad}");
    }
}

#[test]
fn list_pages_keep_s3_order_and_decode_keys() {
    let body = listing(
        "entries/",
        &[
            (K, "v1", false, 5),
            ("entries/000000000002.json", "m1", true, 0),
            ("entries/000000000002.json", "v2b", false, 5),
            ("entries/a%26b%20c.json", "v2a", false, 5),
        ],
        true,
        Some(("entries/a%26b%20c.json", "v2a")),
    );
    let p = parse_list_page(&body, "entries/").unwrap();
    assert!(p.truncated);
    assert_eq!(
        p.next_key_marker.as_deref(),
        Some("entries/a&b c.json"),
        "markers are decoded too"
    );
    let keys: Vec<_> = p
        .rows
        .iter()
        .map(|r| {
            (
                r.key.as_str(),
                r.version_id.as_deref().unwrap(),
                r.is_delete_marker,
            )
        })
        .collect();
    assert_eq!(
        keys,
        [
            (K, "v1", false),
            ("entries/000000000002.json", "m1", true),
            ("entries/000000000002.json", "v2b", false),
            ("entries/a&b c.json", "v2a", false)
        ]
    );
    assert_eq!(p.sizes, [Some(5), None, Some(5), Some(5)]);
    assert_eq!(p.rows[0].stored_at, 1_767_225_600_000);
}

#[test]
fn keys_are_never_trimmed() {
    // security review B1: a stray "K " must stay distinct from K.
    let p = parse_list_page(
        &listing(
            "entries/",
            &[
                ("entries/000000000005.json%20", "v", false, 1),
                ("entries/000000000005.json%0A", "w", false, 1),
            ],
            false,
            None,
        ),
        "entries/",
    )
    .unwrap();
    assert_eq!(p.rows[0].key, "entries/000000000005.json ");
    assert_eq!(p.rows[1].key, "entries/000000000005.json\n");
    // Whitespace around a raw (unencoded) value is kept as well.
    let raw = br#"<ListVersionsResult><Prefix>entries/</Prefix><EncodingType>url</EncodingType><IsTruncated>false</IsTruncated><Version><Key>entries/x.json </Key><VersionId>v</VersionId><LastModified>2026-01-01T00:00:00Z</LastModified></Version></ListVersionsResult>"#;
    assert_eq!(
        parse_list_page(raw, "entries/").unwrap().rows[0].key,
        "entries/x.json "
    );
}

#[test]
fn anything_but_a_complete_listing_fails_the_page() {
    // test review 1-2, security review N2-N3: never a false end of log.
    let good = listing("entries/", &[], false, None);
    assert!(
        parse_list_page(&good, "entries/").unwrap().rows.is_empty(),
        "a real empty listing"
    );
    let s = String::from_utf8(good).unwrap();
    let cases: Vec<(String, &str)> = vec![
        (String::new(), "empty body"),
        ("<Error><Code>InternalError</Code></Error>".into(), "an error document"),
        ("<html><body>x</body></html>".into(), "html"),
        (s.replace("<IsTruncated>false</IsTruncated>", ""), "no IsTruncated"),
        (s.replace("<IsTruncated>false</IsTruncated>", "<IsTruncated>False</IsTruncated>"), "odd IsTruncated"),
        (s.replace("<EncodingType>url</EncodingType>", ""), "no url encoding"),
        (s.replace("<Prefix>entries/</Prefix>", "<Prefix>other/</Prefix>"), "another prefix"),
        (s.replace("</ListVersionsResult>", ""), "cut short"),
        (s.replace("</ListVersionsResult>", "</ListVersionsResult><ListVersionsResult/>"), "two roots"),
        (s.replace("<?xml version=\"1.0\" encoding=\"UTF-8\"?>", "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a \"a\">]>"), "a DTD"),
        (s.replace("</ListVersionsResult>", "<Version><Key>entries/1.json</Key><LastModified>2026-01-01T00:00:00Z</LastModified></Version></ListVersionsResult>"), "no version id"),
        (s.replace("</ListVersionsResult>", "<Version><Key>entries/1.json</Key><VersionId>v</VersionId></Version></ListVersionsResult>"), "no time"),
        (s.replace("</ListVersionsResult>", "<Version><Key>other/1.json</Key><VersionId>v</VersionId><LastModified>2026-01-01T00:00:00Z</LastModified></Version></ListVersionsResult>"), "outside the prefix"),
        (s.replace("</ListVersionsResult>", "<Version><Key>entries/&a;</Key><VersionId>v</VersionId><LastModified>2026-01-01T00:00:00Z</LastModified></Version></ListVersionsResult>"), "a custom entity"),
        (s.replace("</ListVersionsResult>", "<Version><Key>entries/%zz.json</Key><VersionId>v</VersionId><LastModified>2026-01-01T00:00:00Z</LastModified></Version></ListVersionsResult>"), "bad percent encoding"),
        (s.replace("</ListVersionsResult>", &format!("{}{}</ListVersionsResult>", "<a>".repeat(20), "</a>".repeat(20))), "nested too deep"),
    ];
    for (body, what) in cases {
        assert!(
            parse_list_page(body.as_bytes(), "entries/").is_err(),
            "{what}"
        );
    }
}

#[test]
fn config_is_checked() {
    let ok = S3Config::new(
        "https://s3.eu-central-1.amazonaws.com",
        "eu-central-1",
        "pb-release-log",
    );
    assert!(S3Client::new(ok.clone()).is_ok());
    for (ep, region, bucket) in [
        (
            "http://s3.eu-central-1.amazonaws.com",
            "eu-central-1",
            "pb-release-log",
        ),
        (
            "https://s3.amazonaws.com/path",
            "eu-central-1",
            "pb-release-log",
        ),
        ("https://user@host", "eu-central-1", "pb-release-log"),
        ("s3.amazonaws.com", "eu-central-1", "pb-release-log"),
        ("https://s3.amazonaws.com", "EU", "pb-release-log"),
        ("https://s3.amazonaws.com", "eu-central-1", "Bad_Bucket"),
        ("https://s3.amazonaws.com", "eu-central-1", "a/b"),
    ] {
        assert!(
            S3Client::new(S3Config::new(ep, region, bucket)).is_err(),
            "{ep} {region} {bucket}"
        );
    }
    let mut local = S3Config::new("http://aws:4566", "eu-central-1", "s-signing");
    assert!(
        S3Client::new(local.clone()).is_err(),
        "plain http needs the local flag"
    );
    local.allow_plain_http = true;
    local.addressing = Addressing::Path;
    let c = S3Client::new(local).unwrap();
    assert_eq!(c.path(Some(K)), "/s-signing/entries/000000000001.json");
    let v = S3Client::new(ok).unwrap();
    assert_eq!(
        v.base,
        "https://pb-release-log.s3.eu-central-1.amazonaws.com"
    );
    assert_eq!(v.path(Some("entries/a b.json")), "/entries/a%20b.json");
}

#[test]
fn credentials_are_never_printed() {
    let c = Creds {
        access_key_id: "AKIDEXAMPLE".into(),
        secret_access_key: Zeroizing::new("s3cr3t".into()),
        session_token: None,
    };
    let s = format!(
        "{c:?} {:?}",
        S3Config {
            creds: Some(c.clone()),
            ..S3Config::new("https://h", "eu-central-1", "bbb")
        }
    );
    assert!(!s.contains("s3cr3t") && !s.contains("AKIDEXAMPLE"), "{s}");
}

#[test]
fn errors_are_classified() {
    assert!(
        matches!(S3Client::error_for(403, b"<Error><Code>AccessDenied</Code></Error>"), S3Error::Fatal(m) if m.contains("AccessDenied"))
    );
    assert!(matches!(
        S3Client::error_for(404, b"<Error><Code>NoSuchBucket</Code></Error>"),
        S3Error::Fatal(_)
    ));
    assert!(matches!(
        S3Client::error_for(503, b"<Error><Code>SlowDown</Code></Error>"),
        S3Error::Transient(_)
    ));
    assert!(matches!(
        S3Client::error_for(429, b""),
        S3Error::Transient(_)
    ));
    let S3Error::Fatal(m) = S3Client::error_for(400, b"<Code>Bad\x1b[31mCode\n</Code>") else {
        panic!()
    };
    assert!(!m.contains('\x1b') && !m.contains('\n'));
}

// ---------------------------------------------------------------- HTTP behaviour (stub)

#[test]
fn a_200_that_is_not_a_listing_is_never_an_end_of_log() {
    for body in [
        Vec::new(),
        b"<Error><Code>InternalError</Code></Error>".to_vec(),
        b"<html></html>".to_vec(),
    ] {
        let (ep, _) = stub(vec![ok(body)]);
        assert!(client(&ep).stored_entry(K).is_err());
        let (ep, _) = stub(vec![ok(b"<html></html>".to_vec())]);
        assert!(client(&ep).read_log().is_err());
    }
}

#[test]
fn a_stray_key_extending_an_entry_key_is_neither_its_version_nor_its_end() {
    // security review B1: "K " listed after K (byte order) is not a version of K.
    let (ep, log) = stub(vec![
        ok(listing(
            K,
            &[
                (K, "v1", false, 2),
                ("entries/000000000001.json%20", "junk", false, 2),
            ],
            false,
            None,
        )),
        object("v1", b"{}"),
    ]);
    let se = client(&ep).stored_entry(K).unwrap();
    assert_eq!(se.versions, 1);
    assert_eq!(se.bytes.as_deref().unwrap(), b"{}");
    assert!(log.lock().unwrap()[1].contains("versionId=v1"));
    // Only the stray exists: K has no versions (the end of the log, correctly).
    let (ep, _) = stub(vec![ok(listing(
        K,
        &[("entries/000000000001.json%20", "junk", false, 2)],
        false,
        None,
    ))]);
    assert_eq!(client(&ep).stored_entry(K).unwrap().versions, 0);
}

#[test]
fn junk_keys_extending_the_key_are_not_paged_through() {
    // security review N1: the listing stops at the first other key, even mid-page.
    let rows: Vec<Row> = vec![
        (K, "v1", false, 2),
        ("entries/000000000001.json.x", "j", false, 2),
    ];
    let (ep, log) = stub(vec![
        ok(listing(
            K,
            &rows,
            true,
            Some(("entries/000000000001.json.x", "j")),
        )),
        object("v1", b"{}"),
    ]);
    assert_eq!(client(&ep).stored_entry(K).unwrap().versions, 1);
    assert_eq!(log.lock().unwrap().len(), 2, "one listing page, one GET");
}

#[test]
fn oversized_objects_are_a_no_op_not_a_pause() {
    // read up to the cap, never an error. Listed size known: no download at all.
    let big = vec![b'x'; 2 << 20];
    let (ep, log) = stub(vec![
        ok(listing(K, &[(K, "v1", false, 1)], false, None)),
        object("v1", &big),
    ]);
    let se = client(&ep).stored_entry(K).unwrap();
    assert_eq!(se.bytes.as_ref().unwrap().len(), READ_CAP);
    assert!(!se.full_object_checksum);
    assert_eq!(log.lock().unwrap().len(), 2, "no retries");
    let (ep, log) = stub(vec![ok(listing(
        K,
        &[(K, "v1", false, 2 << 20)],
        false,
        None,
    ))]);
    let se = client(&ep).stored_entry(K).unwrap();
    assert_eq!(se.bytes.as_ref().unwrap().len(), READ_CAP);
    assert!(!se.full_object_checksum);
    assert_eq!(log.lock().unwrap().len(), 1, "never downloaded");
}

#[test]
fn the_get_must_return_the_listed_version() {
    let (ep, _) = stub(vec![
        ok(listing(K, &[(K, "v1", false, 2)], false, None)),
        object("v2", b"{}"),
    ]);
    let se = client(&ep).stored_entry(K).unwrap();
    assert!(se.bytes.is_err(), "a pause");
    let (ep, _) = stub(vec![
        ok(listing(K, &[(K, "v1", false, 2)], false, None)),
        (200, vec![], b"{}".to_vec()),
    ]);
    assert!(
        client(&ep).stored_entry(K).unwrap().bytes.is_err(),
        "no version header"
    );
    let (ep, _) = stub(vec![
        ok(listing(K, &[(K, "v1", false, 2)], false, None)),
        (
            404,
            vec![],
            b"<Error><Code>NoSuchVersion</Code></Error>".to_vec(),
        ),
    ]);
    let se = client(&ep).stored_entry(K).unwrap();
    assert_eq!(se.versions, 1);
    assert!(se.bytes.is_err());
}

#[test]
fn paging_follows_markers_and_refuses_ones_that_do_not_advance() {
    let p1 = listing("entries/", &[(K, "v1", false, 2)], true, Some((K, "v1")));
    let p2 = listing(
        "entries/",
        &[("entries/000000000002.json", "v2", false, 2)],
        false,
        None,
    );
    let (ep, log) = stub(vec![ok(p1.clone()), ok(p2)]);
    assert_eq!(client(&ep).list_entry_versions().unwrap().len(), 2);
    let second = log.lock().unwrap()[1].clone();
    assert!(
        second.contains("key-marker=entries%2F000000000001.json")
            && second.contains("version-id-marker=v1"),
        "{second}"
    );
    assert!(second.contains("encoding-type=url"));
    // The same markers twice: refused, not followed forever.
    let (ep, log) = stub(vec![ok(p1.clone()), ok(p1.clone()), ok(p1.clone())]);
    assert!(client(&ep).list_entry_versions().is_err());
    assert_eq!(log.lock().unwrap().len(), 2);
    // Truncated without a marker, or with an empty one.
    let (ep, _) = stub(vec![ok(listing("entries/", &[], true, None))]);
    assert!(client(&ep).list_entry_versions().is_err());
    let (ep, _) = stub(vec![ok(listing("entries/", &[], true, Some(("", ""))))]);
    assert!(client(&ep).list_entry_versions().is_err());
    // Backwards.
    let back = listing(
        "entries/",
        &[],
        true,
        Some(("entries/000000000000.json", "x")),
    );
    let (ep, _) = stub(vec![ok(p1), ok(back)]);
    assert!(client(&ep).list_entry_versions().is_err());
}

#[test]
fn retries_are_bounded_and_fatal_answers_are_not_retried() {
    let (ep, log) = stub(vec![
        (
            503,
            vec![],
            b"<Error><Code>SlowDown</Code></Error>".to_vec(),
        ),
        ok(listing("entries/", &[], false, None)),
    ]);
    assert!(client(&ep).list_entry_versions().unwrap().is_empty());
    assert_eq!(log.lock().unwrap().len(), 2, "retried once");
    let (ep, log) = stub((0..10).map(|_| (503, vec![], Vec::new())).collect());
    assert!(matches!(
        client(&ep).list_entry_versions(),
        Err(S3Error::Transient(_))
    ));
    assert_eq!(log.lock().unwrap().len(), MAX_ATTEMPTS as usize);
    // A 403 with a huge body is still a 403: fatal, one request.
    let mut big = b"<Error><Code>AccessDenied</Code>".to_vec();
    big.extend(vec![b' '; 1 << 20]);
    let (ep, log) = stub(vec![(403, vec![], big), (403, vec![], vec![])]);
    assert!(
        matches!(client(&ep).list_entry_versions(), Err(S3Error::Fatal(m)) if m.contains("403"))
    );
    assert_eq!(log.lock().unwrap().len(), 1);
    // A redirect is refused, never followed.
    let (ep, log) = stub(vec![
        (301, vec![("location", "http://elsewhere/".into())], vec![]),
        ok(vec![]),
    ]);
    assert!(matches!(
        client(&ep).list_entry_versions(),
        Err(S3Error::Fatal(_))
    ));
    assert_eq!(log.lock().unwrap().len(), 1);
}

#[test]
fn one_deadline_covers_the_whole_operation() {
    let (ep, _) = stub((0..100).map(|_| (503, vec![], Vec::new())).collect());
    let mut c = S3Config::new(&ep, "eu-central-1", "bkt");
    c.addressing = Addressing::Path;
    c.allow_plain_http = true;
    c.backoff = Duration::from_millis(40);
    c.deadline = Duration::from_millis(100);
    let t = Instant::now();
    assert!(S3Client::new(c).unwrap().list_entry_versions().is_err());
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
}

#[test]
fn put_reads_back_on_412() {
    let body = b"{\"a\":1}";
    let (ep, log) = stub(vec![(200, vec![], vec![])]);
    assert_eq!(client(&ep).put_if_absent(K, body).unwrap(), Put::Created);
    assert!(log.lock().unwrap()[0].starts_with("PUT /bkt/entries/000000000001.json"));
    let (ep, _) = stub(vec![
        (412, vec![], vec![]),
        ok(listing(K, &[(K, "v1", false, 7)], false, None)),
        object("v1", body),
    ]);
    assert_eq!(
        client(&ep).put_if_absent(K, body).unwrap(),
        Put::AlreadySame,
        "an earlier attempt landed"
    );
    let (ep, _) = stub(vec![
        (412, vec![], vec![]),
        ok(listing(K, &[(K, "v1", false, 7)], false, None)),
        object("v1", b"{\"other\":1}"),
    ]);
    assert_eq!(client(&ep).put_if_absent(K, body).unwrap(), Put::Conflict);
    let (ep, _) = stub(vec![
        (412, vec![], vec![]),
        ok(listing(K, &[], false, None)),
    ]);
    assert!(
        matches!(
            client(&ep).put_if_absent(K, body),
            Err(S3Error::Transient(_))
        ),
        "412 but nothing there: retry later"
    );
    assert!(client("http://127.0.0.1:1")
        .put_if_absent("entries/../x.json", body)
        .is_err());
}

#[test]
fn uploads_carry_no_encryption_headers() {
    // entries/ objects are SSE-S3 only, so every reader can fetch them: no KMS, no SSE-C.
    let (ep, log) = stub(vec![(200, vec![], vec![])]);
    let mut c = S3Config::new(&ep, "eu-central-1", "bkt");
    c.addressing = Addressing::Path;
    c.allow_plain_http = true;
    c.creds = Some(Creds {
        access_key_id: "AKID".into(),
        secret_access_key: Zeroizing::new("s".into()),
        session_token: None,
    });
    S3Client::new(c).unwrap().put_if_absent(K, b"{}").unwrap();
    let req = log.lock().unwrap()[0].clone();
    assert!(
        req.contains("\nif-none-match: *") && req.contains("\nx-amz-checksum-sha256:"),
        "{req}"
    );
    assert!(
        !req.contains("x-amz-server-side-encryption")
            && !req.contains("x-amz-storage-class")
            && !req.contains("x-amz-acl"),
        "{req}"
    );
}

#[test]
fn a_get_with_a_checksum_but_no_type_is_a_no_op() {
    // on the live path: only x-amz-checksum-type FULL_OBJECT counts.
    let body = b"{}";
    let reply = (
        200,
        vec![
            ("x-amz-version-id", "v1".into()),
            ("x-amz-checksum-sha256", rules::s3_checksum_sha256(body)),
        ],
        body.to_vec(),
    );
    let (ep, _) = stub(vec![
        ok(listing(K, &[(K, "v1", false, 2)], false, None)),
        reply,
    ]);
    let se = client(&ep).stored_entry(K).unwrap();
    assert_eq!(se.bytes.as_deref().unwrap(), body);
    assert!(!se.full_object_checksum);
}

/// A real-shaped ListObjectsV2 page from a trail bucket: S3 escapes each ETag as
/// `&quot;…&quot;`. The predefined entities
/// and character references decode; a custom entity or a DTD still fails the page.
#[test]
fn list_v2_decodes_predefined_entities_and_refuses_custom_ones() {
    let page = |etag: &str| {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>example-trail-111122223333</Name><Prefix>AWSLogs/111122223333/CloudTrail/eu-central-1/2026/12/09/</Prefix><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys><EncodingType>url</EncodingType><IsTruncated>false</IsTruncated><Contents><Key>AWSLogs/111122223333/CloudTrail/eu-central-1/2026/12/09/111122223333_CloudTrail_eu-central-1_20261209T0005Z_abc.json.gz</Key><LastModified>2026-12-09T00:05:12.000Z</LastModified><ETag>{etag}</ETag><ChecksumAlgorithm>CRC64NVME</ChecksumAlgorithm><ChecksumType>FULL_OBJECT</ChecksumType><Size>1234</Size><StorageClass>STANDARD</StorageClass></Contents></ListBucketResult>"
        )
    };
    let prefix = "AWSLogs/111122223333/CloudTrail/eu-central-1/2026/12/09/";
    for etag in [
        "&quot;0123456789abcdef0123456789abcdef&quot;",
        "&#34;x&#x22;&amp;&lt;&gt;&apos;",
    ] {
        let (keys, next) = parse_list_v2(page(etag).as_bytes(), prefix).unwrap();
        assert_eq!(keys.len(), 1);
        assert!(keys[0].ends_with("_abc.json.gz"));
        assert_eq!(next, None);
    }
    // An entity in a key decodes too, then must still be url-decoded and inside the prefix.
    let amp = page("&quot;e&quot;").replace("_abc.json.gz", "_a&amp;b.json.gz");
    assert!(parse_list_v2(amp.as_bytes(), prefix).unwrap().0[0].ends_with("_a&b.json.gz"));
    for bad in ["&custom;", "&#xD800;", "&#;"] {
        assert!(
            parse_list_v2(page(bad).as_bytes(), prefix).is_err(),
            "{bad} must fail the page"
        );
    }
    let dtd = page("&quot;e&quot;").replacen(
        "<ListBucketResult",
        "<!DOCTYPE x [<!ENTITY e \"y\">]><ListBucketResult",
        1,
    );
    assert!(parse_list_v2(dtd.as_bytes(), prefix).is_err());
}

#[test]
fn get_object_returns_user_metadata_headers() {
    let (ep, _) = stub(vec![(
        200,
        vec![
            ("x-amz-meta-signature", "ab01".into()),
            ("X-Amz-Meta-Signature-Algorithm", "SHA256withRSA".into()),
            ("Content-Encoding", "gzip".into()),
        ],
        b"body".to_vec(),
    )]);
    let (body, h) = client(&ep).get_object("k.json.gz", 1 << 20).unwrap();
    assert_eq!(body, b"body");
    assert_eq!(
        h.get("x-amz-meta-signature").map(String::as_str),
        Some("ab01"),
        "{h:?}"
    );
    assert_eq!(
        h.get("x-amz-meta-signature-algorithm").map(String::as_str),
        Some("SHA256withRSA"),
        "{h:?}"
    );
}

#[test]
fn any_number_of_user_metadata_headers_is_read() {
    let mut reply = object("v1", b"{}");
    let many = vec![("x-amz-meta-a", String::new()); 1000];
    // Before and after the headers the client needs.
    reply.1.splice(0..0, many.clone());
    reply.1.extend(many.clone());
    let (ep, log) = stub(vec![reply]);
    let f = client(&ep).get_version(K, "v1").unwrap();
    assert_eq!(f.bytes, b"{}");
    assert_eq!(f.checksum_sha256, Some(rules::s3_checksum_sha256(b"{}")));
    assert_eq!(f.checksum_type.as_deref(), Some("FULL_OBJECT"));
    assert_eq!(log.lock().unwrap().len(), 1, "no retries");
    // The digest signature is still returned among them.
    let mut headers = many;
    headers.push(("x-amz-meta-signature", "ab01".into()));
    let (ep, _) = stub(vec![(200, headers, b"body".to_vec())]);
    let (_, h) = client(&ep).get_object("k.json.gz", 1 << 20).unwrap();
    assert_eq!(
        h.get("x-amz-meta-signature").map(String::as_str),
        Some("ab01")
    );
    assert!(!h.contains_key("x-amz-meta-a"));
}
