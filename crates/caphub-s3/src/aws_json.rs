//! One signed call to an AWS JSON-protocol API (`application/x-amz-json-1.1`, `X-Amz-Target`), for
//! the watcher's CloudTrail `ListPublicKeys` and Secrets Manager `GetSecretValue`. Same rules as
//! the S3 client: HTTPS only, no redirects, no proxy, credentials from the standard environment
//! (`Creds::from_env`, what a Lambda role provides), a global timeout and a capped answer.

use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{sign, SignableBody, SignableRequest, SigningSettings};
use aws_sigv4::sign::v4;

use crate::client::Creds;

/// Largest answer read.
pub const MAX_ANSWER: u64 = 1 << 20;

/// A non-AWS endpoint for every service (dev only: the aws-gate): requests go
/// to `base` with `Host: host`, and TLS trusts ONLY `roots` (DER), never the system store.
#[derive(Clone, Debug)]
pub struct Endpoint {
    /// `https://host[:port]`, no path.
    pub base: String,
    /// The Host header and signed host, e.g. `aws:4443`.
    pub host: String,
    /// The only trusted CA certificates (DER).
    pub roots: Vec<Vec<u8>>,
}

impl Endpoint {
    /// Parses `https://host[:port]` (no path, query, user info) and the PEM CA bundle.
    pub fn new(url: &str, ca_pem: &[u8]) -> Result<Self, String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or("the AWS endpoint must be https://host[:port]")?;
        let host = rest.strip_suffix('/').unwrap_or(rest);
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
        {
            return Err("the AWS endpoint must be https://host[:port] with no path".into());
        }
        let mut roots = Vec::new();
        for item in rustls::pki_types::pem::PemObject::pem_slice_iter(ca_pem) {
            let c: rustls::pki_types::CertificateDer =
                item.map_err(|_| "AWS endpoint CA: not PEM")?;
            roots.push(c.as_ref().to_vec());
        }
        if roots.is_empty() {
            return Err("AWS endpoint CA: no certificate".into());
        }
        Ok(Endpoint {
            base: format!("https://{host}"),
            host: host.to_string(),
            roots,
        })
    }
}

/// `POST https://<service>.<region>.amazonaws.com/` with `target` and a JSON `body`, signed for
/// `service`; the answer's JSON on HTTP 200, else an error naming the status and AWS's error type.
pub fn call(
    creds: &Creds,
    region: &str,
    service: &str,
    target: &str,
    body: &serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    call_via(None, creds, region, service, target, body, timeout)
}

/// [`call`], or with `endpoint` set: the same signed call to that endpoint, trusting only its CA.
pub fn call_via(
    endpoint: Option<&Endpoint>,
    creds: &Creds,
    region: &str,
    service: &str,
    target: &str,
    body: &serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let ok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if !ok(region) || !ok(service) {
        return Err("region and service must be lowercase names".into());
    }
    let (host, url) = match endpoint {
        Some(e) => (e.host.clone(), format!("{}/", e.base)),
        None => {
            let h = format!("{service}.{region}.amazonaws.com");
            let u = format!("https://{h}/");
            (h, u)
        }
    };
    let payload = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let headers = [
        ("host", host.as_str()),
        ("content-type", "application/x-amz-json-1.1"),
        ("x-amz-target", target),
    ];
    let identity = Credentials::new(
        creds.access_key_id.clone(),
        creds.secret_access_key.to_string(),
        creds.session_token.as_ref().map(|t| t.to_string()),
        None,
        "caphub-s3",
    )
    .into();
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(service)
        .time(SystemTime::now())
        .settings(SigningSettings::default())
        .build()
        .map_err(|e| format!("signing: {e}"))?
        .into();
    let signable = SignableRequest::new(
        "POST",
        &url,
        headers.iter().copied(),
        SignableBody::Bytes(&payload),
    )
    .map_err(|e| format!("signing: {e}"))?;
    let (instructions, _) = sign(signable, &params)
        .map_err(|e| format!("signing: {e}"))?
        .into_parts();

    // With an endpoint: ONLY its CA, never the system store (a gate is not AWS).
    let certs: Vec<ureq::tls::Certificate<'static>> = match endpoint {
        Some(e) => e
            .roots
            .iter()
            .map(|c| ureq::tls::Certificate::from_der(c).to_owned())
            .collect(),
        None => rustls_native_certs::load_native_certs()
            .certs
            .iter()
            .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
            .collect(),
    };
    if certs.is_empty() {
        return Err("no system root certificates".into());
    }
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)))
        .build();
    let agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .max_redirects(0)
        .proxy(None)
        .https_only(true)
        .timeout_global(Some(timeout))
        .build()
        .new_agent();
    let mut rq = agent.post(&url);
    for (k, v) in headers.iter().skip(1) {
        rq = rq.header(*k, *v);
    }
    for (k, v) in instructions.headers() {
        rq = rq.header(k, v);
    }
    let mut resp = rq
        .send(&payload[..])
        .map_err(|e| format!("{service} {target}: {e}"))?;
    let status = resp.status().as_u16();
    let mut bytes = Vec::new();
    resp.body_mut()
        .with_config()
        .limit(u64::MAX)
        .reader()
        .take(MAX_ANSWER + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{service}: reading the answer: {e}"))?;
    if bytes.len() as u64 > MAX_ANSWER {
        return Err(format!("{service}: answer larger than {MAX_ANSWER} bytes"));
    }
    let v: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| format!("{service} {target}: HTTP {status}, not JSON"))?;
    if status != 200 {
        // AWS JSON errors carry "__type"; never echo the rest (it may quote request data).
        let kind: String = v
            .get("__type")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '#' || *c == '.')
            .take(96)
            .collect();
        return Err(format!("{service} {target}: HTTP {status} {kind}"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::Endpoint;

    const PEM: &[u8] = include_bytes!("../../caphub-verify/tests/vectors/devroot/root.pem");

    #[test]
    fn endpoint_is_https_host_port_without_path_and_needs_a_ca() {
        let e = Endpoint::new("https://aws:4443", PEM).unwrap();
        assert_eq!(
            (e.base.as_str(), e.host.as_str()),
            ("https://aws:4443", "aws:4443")
        );
        assert_eq!(e.roots.len(), 1);
        assert_eq!(
            Endpoint::new("https://aws:4443/", PEM).unwrap().host,
            "aws:4443"
        );
        for bad in [
            "http://aws:4443",
            "https://",
            "https://aws:4443/x",
            "https://user@aws",
            "https://aws?x=1",
            "aws:4443",
        ] {
            assert!(Endpoint::new(bad, PEM).is_err(), "{bad}");
        }
        assert!(Endpoint::new("https://aws:4443", b"no pem here").is_err());
    }
}
