//! The filter alone, and a real agent against an in-process plain HTTP server.

use super::*;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

const SUM: &str = "x-amz-checksum-sha256";

/// 1000 short metadata headers, in mixed case.
fn metadata() -> String {
    (0..1000)
        .map(|i| match i % 2 {
            0 => format!("x-amz-meta-{i}: \r\n"),
            _ => format!("X-Amz-Meta-{i}: v\r\n"),
        })
        .collect()
}

fn answer(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{}{SUM}: abc=\r\n\r\n{body}",
        body.len(),
        metadata()
    )
}

/// Reads one request without a body; false when the client is gone.
fn read_request(r: &mut BufReader<TcpStream>) -> bool {
    loop {
        let mut line = String::new();
        match r.read_line(&mut line) {
            Ok(0) | Err(_) => return false,
            Ok(_) if line == "\r\n" => return true,
            Ok(_) => {}
        }
    }
}

/// Serves `answers` in order on ONE connection, writing `step` bytes at a time. A second
/// connection is never answered.
fn serve(answers: Vec<String>, step: usize) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/k", l.local_addr().unwrap());
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_nodelay(true).unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        for a in answers {
            if !read_request(&mut r) {
                return;
            }
            for part in a.as_bytes().chunks(step) {
                if s.write_all(part).is_err() {
                    return;
                }
            }
        }
        // Keep the connection open until the client closes it.
        read_request(&mut r);
    });
    url
}

/// Sends a head that never ends: `line` again and again, `pause` apart.
fn serve_endless(line: &'static str, pause: Duration) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/k", l.local_addr().unwrap());
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        read_request(&mut r);
        let mut next = "HTTP/1.1 200 OK\r\n";
        while s.write_all(next.as_bytes()).is_ok() {
            next = line;
            std::thread::sleep(pause);
        }
    });
    url
}

fn agent(timeout: Duration) -> Agent {
    new_agent(
        Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None)
            .timeout_global(Some(timeout))
            .build(),
    )
}

/// Checks the status and headers of an [`answer`] and returns its body.
fn check(mut r: ureq::http::Response<ureq::Body>) -> String {
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers().get(SUM).unwrap().to_str().unwrap(), "abc=");
    assert!(!r
        .headers()
        .keys()
        .any(|k| k.as_str().starts_with("x-amz-meta-")));
    String::from_utf8(r.body_mut().read_to_vec().unwrap()).unwrap()
}

const LIMIT: Duration = Duration::from_secs(20);

#[test]
fn many_metadata_headers_on_get_and_head_over_one_connection() {
    let head_only = answer("hello").strip_suffix("hello").unwrap().to_string();
    for step in [1, 7, 1 << 20] {
        let url = serve(vec![answer("one"), head_only.clone(), answer("two")], step);
        let a = agent(LIMIT);
        assert_eq!(check(a.get(&url).call().unwrap()), "one", "step {step}");
        assert_eq!(check(a.head(&url).call().unwrap()), "", "step {step}");
        assert_eq!(check(a.get(&url).call().unwrap()), "two", "step {step}");
    }
}

#[test]
fn bodies_are_never_filtered() {
    let text = "x-amz-meta-a: b\r\n\r\nx-amz-meta-a: b\r\n";
    let chunked = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n{}{SUM}: abc=\r\n\r\n{:x}\r\n{text}\r\n0\r\n\r\n",
        metadata(),
        text.len()
    );
    for step in [1, 1 << 20] {
        let url = serve(vec![answer(text), chunked.clone(), answer(text)], step);
        let a = agent(LIMIT);
        for _ in 0..3 {
            assert_eq!(check(a.get(&url).call().unwrap()), text, "step {step}");
        }
    }
}

#[test]
fn interim_answers_are_skipped() {
    let interim = format!(
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n{}\r\n",
        metadata()
    );
    for step in [1, 1 << 20] {
        let url = serve(
            vec![format!("{interim}{}", answer("one")), answer("two")],
            step,
        );
        let a = agent(LIMIT);
        assert_eq!(check(a.get(&url).call().unwrap()), "one", "step {step}");
        assert_eq!(check(a.get(&url).call().unwrap()), "two", "step {step}");
    }
}

#[test]
fn an_endless_head_is_refused_by_size() {
    for line in ["x-amz-meta-a: b\r\n", "x-amz-meta-a"] {
        let url = serve_endless(line, Duration::ZERO);
        let e = agent(LIMIT).get(&url).call().unwrap_err();
        assert!(matches!(e, Error::LargeResponseHeader(..)), "{e:?}");
    }
}

#[test]
fn an_endless_head_is_refused_by_time() {
    let url = serve_endless("x-amz-meta-a: b\r\n", Duration::from_millis(20));
    let start = Instant::now();
    let e = agent(Duration::from_millis(500))
        .get(&url)
        .call()
        .unwrap_err();
    assert!(matches!(e, Error::Timeout(_)), "{e:?}");
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn only_unused_metadata_lines_are_dropped() {
    let raw = b"HTTP/1.1 200 OK\r\nETag: x-amz-meta-a\r\nx-amz-meta-a: b\r\nX-AMZ-META-Signature: 1\r\nx-amz-meta-signature-algorithm: 2\r\nx-amz-meta-signature-x: 3\r\nx-amz-metadata: 4\r\nx-amz-missing-meta: 5\r\n\r\nx-amz-meta-a: b\r\n";
    let want = b"HTTP/1.1 200 OK\r\nETag: x-amz-meta-a\r\nX-AMZ-META-Signature: 1\r\nx-amz-meta-signature-algorithm: 2\r\nx-amz-metadata: 4\r\nx-amz-missing-meta: 5\r\n\r\n";
    for step in 1..=raw.len() {
        let mut h = Head::new(1024);
        let mut used = 0;
        for part in raw.chunks(step) {
            used += h.feed(part).unwrap();
        }
        assert_eq!(h.input(), &want[..], "step {step}");
        assert!(!h.open);
        assert_eq!(&raw[used..], b"x-amz-meta-a: b\r\n", "step {step}");
    }
}

#[test]
fn the_size_limit_counts_dropped_lines() {
    let raw = b"HTTP/1.1 200 OK\r\nx-amz-meta-a: b\r\n\r\n";
    assert_eq!(Head::new(raw.len()).feed(raw).unwrap(), raw.len());
    assert!(matches!(
        Head::new(raw.len() - 1).feed(raw),
        Err(Error::LargeResponseHeader(..))
    ));
}
