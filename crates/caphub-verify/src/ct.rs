//! Public certificate-transparency lookup for `caphub verify cert`, through a crt.sh-style endpoint
//! (configurable; never contacted in CI). Only the public keys-host names leave this machine.
//! TLS to the endpoint is ordinary web PKI (system roots): this fetches public data, and a hidden
//! certificate would only be found later by the next run or another watcher.
//!
//! Endpoint contract (crt.sh): `GET {base}/?q=<host>&output=json`, `?q=%25.<host>` (every name
//! under it, FORMATS §71.156) and `?q=%2A.<parent>` (§44.3) → JSON arrays of entries with an
//! integer `id`; `GET {base}/?d=<id>` → the certificate (PEM or DER).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cert::LoggedCert;
use crate::live::parse_http;
use sha2::Digest;

/// Largest response read (a JSON listing for a busy name stays well below this).
pub const MAX_CT_RESPONSE: usize = 8 << 20;
/// Most certificates fetched per run (each is one request).
pub const MAX_CERTS: usize = 2000;

#[derive(Debug, thiserror::Error)]
pub enum CtError {
    #[error("endpoint must be https://host[:port][/path]")]
    Endpoint,
    #[error("connect: {0}")]
    Connect(String),
    #[error("TLS: {0}")]
    Tls(String),
    #[error("HTTP: {0}")]
    Http(String),
    #[error("timed out")]
    Timeout,
    #[error("more than {MAX_CERTS} logged certificates; narrow the query")]
    TooMany,
}

/// A parsed `https://host[:port][/base]` endpoint.
pub struct Endpoint {
    host: String,
    port: u16,
    base: String,
    /// TLS SNI and HTTP Host when they differ from the dialled host (a ledger reached through
    /// a public name that routes by SNI). The server certificate is still verified by the
    /// caller's verifier, never by this name.
    sni: Option<String>,
}

impl Endpoint {
    /// Sends `name` as the TLS SNI and HTTP Host instead of the URL's host, which stays the
    /// address dialled. `name` must be a DNS name (letters, digits, '.', '-').
    pub fn with_sni(mut self, name: &str) -> Result<Self, CtError> {
        if name.is_empty()
            || name.len() > 253
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            || rustls::pki_types::ServerName::try_from(name).is_err()
        {
            return Err(CtError::Endpoint);
        }
        self.sni = Some(name.to_string());
        Ok(self)
    }

    /// The name sent as SNI and Host.
    pub fn sni(&self) -> &str {
        self.sni.as_deref().unwrap_or(&self.host)
    }

    pub fn parse(url: &str) -> Result<Self, CtError> {
        let rest = url.strip_prefix("https://").ok_or(CtError::Endpoint)?;
        let (authority, path) = rest
            .split_once('/')
            .map(|(a, p)| (a, format!("/{p}")))
            .unwrap_or((rest, String::new()));
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().map_err(|_| CtError::Endpoint)?),
            None => (authority, 443),
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        {
            return Err(CtError::Endpoint);
        }
        // The base path goes into the request line: plain path characters only (no spaces, CR/LF,
        // '?' or '%'), so nothing can be smuggled into the request.
        if !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        {
            return Err(CtError::Endpoint);
        }
        Ok(Endpoint {
            host: host.to_string(),
            port,
            base: path.trim_end_matches('/').to_string(),
            sni: None,
        })
    }
}

pub(crate) fn client_config() -> Result<Arc<rustls::ClientConfig>, CtError> {
    let mut roots = rustls::RootCertStore::empty();
    let found = rustls_native_certs::load_native_certs();
    for c in found.certs {
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        return Err(CtError::Tls("no system root certificates".into()));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CtError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// One GET over TLS with a single deadline; returns the body of a 200 response.
fn get(
    ep: &Endpoint,
    cfg: &Arc<rustls::ClientConfig>,
    path_and_query: &str,
    timeout: Duration,
) -> Result<Vec<u8>, CtError> {
    let (status, _, body) = request(ep, cfg, path_and_query, "", timeout, MAX_CT_RESPONSE)?;
    if status != 200 {
        return Err(CtError::Http(format!("status {status}")));
    }
    Ok(body)
}

/// One GET over TLS with a single deadline and a response cap; `extra` is extra header lines,
/// each ending in CRLF (fixed text from the caller, never user input). Returns (status,
/// lowercased headers, body) of any status.
pub fn request(
    ep: &Endpoint,
    cfg: &Arc<rustls::ClientConfig>,
    path_and_query: &str,
    extra: &str,
    timeout: Duration,
    max: usize,
) -> Result<crate::live::HttpParts, CtError> {
    let deadline = Instant::now() + timeout;
    let left = |s: &TcpStream| -> Result<(), CtError> {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(CtError::Timeout);
        }
        s.set_read_timeout(Some(rem))
            .map_err(|e| CtError::Connect(e.to_string()))?;
        s.set_write_timeout(Some(rem))
            .map_err(|e| CtError::Connect(e.to_string()))
    };
    let addr = (ep.host.as_str(), ep.port)
        .to_socket_addrs()
        .map_err(|e| CtError::Connect(e.to_string()))?
        .next()
        .ok_or_else(|| CtError::Connect("no address".into()))?;
    let mut sock =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| CtError::Connect(e.to_string()))?;
    let name = rustls::pki_types::ServerName::try_from(ep.sni().to_string())
        .map_err(|_| CtError::Endpoint)?;
    let mut conn = rustls::ClientConnection::new(cfg.clone(), name)
        .map_err(|e| CtError::Tls(e.to_string()))?;
    while conn.is_handshaking() {
        left(&sock)?;
        conn.complete_io(&mut sock)
            .map_err(|e| CtError::Tls(e.to_string()))?;
    }
    let req = format!(
        "GET {}{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: caphub-verify\r\n{extra}Connection: close\r\n\r\n",
        ep.base,
        path_and_query,
        ep.sni()
    );
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(req.as_bytes())
        .map_err(|e| CtError::Tls(e.to_string()))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        left(tls.sock)?;
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > max {
                    return Err(CtError::Http("response too large".into()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(CtError::Timeout)
            }
            Err(e) => return Err(CtError::Tls(e.to_string())),
        }
    }
    parse_http(&raw).map_err(|e| CtError::Http(e.to_string()))
}

/// Entry ids from a crt.sh JSON listing (deduplicated, sorted).
pub fn ids_from_listing(body: &[u8]) -> Result<Vec<u64>, CtError> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| CtError::Http(format!("listing: {e}")))?;
    let arr = v
        .as_array()
        .ok_or_else(|| CtError::Http("listing is not an array".into()))?;
    // Every entry must carry an integer id: silently dropping one could hide a certificate.
    let mut ids: Vec<u64> = arr
        .iter()
        .map(|e| e.get("id").and_then(|i| i.as_u64()))
        .collect::<Option<_>>()
        .ok_or_else(|| CtError::Http("listing entry without an integer id".into()))?;
    ids.sort_unstable();
    ids.dedup();
    if ids.len() > MAX_CERTS {
        return Err(CtError::TooMany);
    }
    Ok(ids)
}

/// Every certificate logged for `hosts` at `endpoint`.
pub fn fetch_logged(
    endpoint: &str,
    hosts: &[String],
    timeout: Duration,
) -> Result<Vec<LoggedCert>, CtError> {
    let ep = Endpoint::parse(endpoint)?;
    let cfg = client_config()?;
    let mut ids = Vec::new();
    for h in hosts {
        // Host names are validated by the CLI (letters, digits, '.', '-'), so no URL escaping is needed.
        let body = get(&ep, &cfg, &format!("/?q={h}&output=json"), timeout)?;
        let found = ids_from_listing(&body)?;
        // A live keys host has at least its own attested certificate logged: none = we did not look.
        if found.is_empty() {
            return Err(CtError::Http(format!("no logged certificate for {h}")));
        }
        ids.extend(found);
        // FORMATS §71.156: every name UNDER the keys host too (the per-release `r<N>.<host>`, and
        // any other): each must carry an attested key. crt.sh's `%` wildcard, URL-encoded; empty
        // is fine (no such certificate yet).
        let body = get(&ep, &cfg, &subdomain_query(h), timeout)?;
        ids.extend(ids_from_listing(&body)?);
        // FORMATS §44.3: a wildcard for the parent also covers the keys host. Expected to be empty
        // (CAA `issuewild ";"`); anything found must carry an attested key like any other.
        if let Some(q) = wildcard_query(h) {
            let body = get(&ep, &cfg, &q, timeout)?;
            ids.extend(ids_from_listing(&body)?);
        }
    }
    ids.sort_unstable();
    ids.dedup();
    if ids.len() > MAX_CERTS {
        return Err(CtError::TooMany);
    }
    let mut out = Vec::new();
    for id in ids {
        let body = get(&ep, &cfg, &format!("/?d={id}"), timeout)?;
        let der = if body.starts_with(b"-----BEGIN") {
            crate::attestation::pem_to_der(&body)
                .ok_or_else(|| CtError::Http(format!("entry {id}: not a PEM certificate")))?
        } else {
            body
        };
        out.push(LoggedCert {
            source: format!("crt.sh id {id}"),
            der,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_override_is_a_dns_name_and_defaults_to_the_url_host() {
        let ep = Endpoint::parse("https://ledger.example.com:443").unwrap();
        assert_eq!(ep.sni(), "ledger.example.com");
        let ep = ep.with_sni("watch.ledger.example.test").unwrap();
        assert_eq!(ep.sni(), "watch.ledger.example.test");
        for bad in ["", "a b", "x\r\nHost: evil", "a/b", "a:1", &"a".repeat(254)] {
            let ep = Endpoint::parse("https://ledger.example.com").unwrap();
            assert!(ep.with_sni(bad).is_err(), "{bad:?}");
        }
    }

    /// The SNI and Host are the override; the address dialled is still the URL's.
    #[test]
    fn request_sends_the_sni_override_as_sni_and_host() {
        use std::io::Read;
        use std::sync::Mutex;
        const SNI: &str = "watch.ledger.example.test";
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec![SNI.to_string()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(kp.serialize_der()),
                ),
            )
            .unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new((None::<String>, String::new())));
        let s2 = seen.clone();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut c = rustls::ServerConnection::new(Arc::new(server)).unwrap();
            let mut t = rustls::Stream::new(&mut c, &mut s);
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match t.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => req.extend_from_slice(&buf[..n]),
                }
            }
            *s2.lock().unwrap() = (
                t.conn.server_name().map(str::to_string),
                String::from_utf8_lossy(&req).into_owned(),
            );
            let _ = t.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            t.conn.send_close_notify();
            let _ = t.flush();
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let ep = Endpoint::parse(&format!("https://127.0.0.1:{port}"))
            .unwrap()
            .with_sni(SNI)
            .unwrap();
        let (status, _, body) = request(
            &ep,
            &cfg,
            "/v1/watch/streams",
            "",
            Duration::from_secs(10),
            1024,
        )
        .unwrap();
        assert_eq!((status, body.as_slice()), (200, &b"{}"[..]));
        let (sni, req) = seen.lock().unwrap().clone();
        assert_eq!(sni.as_deref(), Some(SNI));
        assert!(req.contains(&format!("\r\nHost: {SNI}\r\n")), "{req}");
    }

    #[test]
    fn spec_watchers_cert_listing_ids_deduplicated_and_bounded() {
        assert_eq!(
            ids_from_listing(br#"[{"id":5},{"id":3},{"id":5,"name_value":"x"}]"#).unwrap(),
            vec![3, 5]
        );
        assert!(ids_from_listing(b"{}").is_err());
        assert!(ids_from_listing(b"not json").is_err());
        let many: Vec<_> = (0..=MAX_CERTS as u64)
            .map(|i| serde_json::json!({"id": i}))
            .collect();
        assert!(matches!(
            ids_from_listing(&serde_json::to_vec(&many).unwrap()),
            Err(CtError::TooMany)
        ));
    }

    #[test]
    fn spec_watchers_cert_endpoint_must_be_https_host() {
        let e = Endpoint::parse("https://crt.sh").unwrap();
        assert_eq!(
            (e.host.as_str(), e.port, e.base.as_str()),
            ("crt.sh", 443, "")
        );
        let e = Endpoint::parse("https://ct.example:8443/api/").unwrap();
        assert_eq!(
            (e.host.as_str(), e.port, e.base.as_str()),
            ("ct.example", 8443, "/api")
        );
        for bad in [
            "http://crt.sh",
            "https://",
            "https://a b",
            "https://x:y",
            "crt.sh",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn spec_watchers_cert_listing_entry_without_integer_id_is_an_error() {
        for bad in [
            &br#"[{"id":"123456"}]"#[..],
            br#"[{"id":1.5e9}]"#,
            br#"[{"id":1},{"cert_id":7}]"#,
        ] {
            assert!(
                ids_from_listing(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn spec_watchers_cert_endpoint_path_cannot_smuggle_into_the_request() {
        for bad in [
            "https://crt.sh/x HTTP/1.1\r\nX: 1",
            "https://crt.sh/a?b",
            "https://crt.sh/%0d%0a",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Endpoint::parse("https://crt.sh/api_v1/x-y.z").is_ok());
    }
}

/// Cert Spotter (SSLMate), the second public source of logged certificates: anonymous, one query
/// per host with subdomains and covering wildcards (FORMATS §44.3), paged by `after`.
pub const CERTSPOTTER: &str = "https://api.certspotter.com";

/// One page of Cert Spotter issuances: the certificates (each `cert_der` must hash to its
/// `cert_sha256`, so a mangled entry is an error, never silently dropped) and the last id.
pub fn certs_from_certspotter(body: &[u8]) -> Result<(Vec<LoggedCert>, Option<String>), CtError> {
    use base64::Engine;
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| CtError::Http(format!("certspotter: {e}")))?;
    let arr = v
        .as_array()
        .ok_or_else(|| CtError::Http("certspotter: not an array".into()))?;
    let mut out = Vec::new();
    let mut last = None;
    for e in arr {
        let field = |k: &str| {
            e.get(k)
                .and_then(|x| x.as_str())
                .ok_or_else(|| CtError::Http(format!("certspotter: issuance without {k}")))
        };
        let id = field("id")?;
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CtError::Http(
                "certspotter: issuance id is not a number".into(),
            ));
        }
        let der = base64::engine::general_purpose::STANDARD
            .decode(field("cert_der")?)
            .map_err(|_| CtError::Http(format!("certspotter id {id}: cert_der is not base64")))?;
        let want = field("cert_sha256")?;
        if hex::encode(sha2::Sha256::digest(&der)) != want.to_ascii_lowercase() {
            return Err(CtError::Http(format!(
                "certspotter id {id}: cert_der does not match cert_sha256"
            )));
        }
        out.push(LoggedCert {
            source: format!("certspotter id {id}"),
            der,
        });
        last = Some(id.to_string());
    }
    Ok((out, last))
}

/// Every certificate Cert Spotter has for `hosts` (subdomains and covering wildcards included).
pub fn fetch_certspotter(
    endpoint: &str,
    hosts: &[String],
    timeout: Duration,
) -> Result<Vec<LoggedCert>, CtError> {
    let ep = Endpoint::parse(endpoint)?;
    let cfg = client_config()?;
    let mut out = Vec::new();
    for h in hosts {
        // Host names are validated by the CLI (letters, digits, '.', '-'); ids are digits only.
        let mut after: Option<String> = None;
        loop {
            let q = format!(
                "/v1/issuances?domain={h}&include_subdomains=true&match_wildcards=true&expand=dns_names&expand=cert_der{}",
                after.as_deref().map(|a| format!("&after={a}")).unwrap_or_default()
            );
            let body = get(&ep, &cfg, &q, timeout)?;
            let (page, last) = certs_from_certspotter(&body)?;
            if page.is_empty() {
                break;
            }
            out.extend(page);
            if out.len() > MAX_CERTS {
                return Err(CtError::TooMany);
            }
            // Pages must advance: a repeated or backwards page is an error, not a loop.
            let num = |s: &Option<String>| s.as_deref().and_then(|x| x.parse::<u128>().ok());
            if after.is_some() && num(&last) <= num(&after) {
                return Err(CtError::Http("certspotter: paging did not advance".into()));
            }
            after = last;
        }
    }
    Ok(out)
}

/// The union of the sources that answered, one certificate per SHA-256 of its DER; an error
/// only if no source answered (FORMATS §33.2: the judgement counts if either source answers).
pub fn merge_sources(
    results: Vec<(&'static str, Result<Vec<LoggedCert>, CtError>)>,
) -> Result<Vec<LoggedCert>, String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let mut answered = false;
    let mut errors = Vec::new();
    for (name, r) in results {
        match r {
            Ok(certs) => {
                answered = true;
                for c in certs {
                    if seen.insert(sha2::Sha256::digest(&c.der).to_vec()) {
                        out.push(c);
                    }
                }
            }
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }
    if !answered {
        return Err(errors.join("; "));
    }
    for e in errors {
        eprintln!(
            "note: one certificate source did not answer ({}); judged on the others",
            crate::cli::clean(e)
        );
    }
    Ok(out)
}

/// FORMATS §71.156: the crt.sh query for every certificate naming something under `host`
/// (`%.<host>`, with `%` URL-encoded).
pub fn subdomain_query(host: &str) -> String {
    format!("/?q=%25.{host}&output=json")
}

/// The CT query for certificates covering `host` through a wildcard on its parent (`*.<parent>`,
/// with `*` URL-encoded). None for a host without a parent domain.
pub fn wildcard_query(host: &str) -> Option<String> {
    let (_, parent) = host.split_once('.')?;
    parent
        .contains('.')
        .then(|| format!("/?q=%2A.{parent}&output=json"))
}

#[cfg(test)]
mod wildcard_tests {
    use super::{subdomain_query, wildcard_query};

    #[test]
    fn spec_formats_44_3_wildcard_for_the_parent_is_queried() {
        assert_eq!(
            wildcard_query("keys.example.com").as_deref(),
            Some("/?q=%2A.example.com&output=json")
        );
        assert_eq!(
            wildcard_query("keys.tenant.example.com").as_deref(),
            Some("/?q=%2A.tenant.example.com&output=json")
        );
        // A parent that is a bare TLD would be "*.com": never queried.
        assert_eq!(wildcard_query("example.com"), None);
        assert_eq!(wildcard_query("localhost"), None);
        assert_eq!(
            subdomain_query("keys-staging.caphub.app"),
            "/?q=%25.keys-staging.caphub.app&output=json"
        );
    }
}
