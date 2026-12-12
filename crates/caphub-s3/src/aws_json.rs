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
    let ok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if !ok(region) || !ok(service) {
        return Err("region and service must be lowercase names".into());
    }
    let host = format!("{service}.{region}.amazonaws.com");
    let url = format!("https://{host}/");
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

    let roots = rustls_native_certs::load_native_certs();
    let certs: Vec<ureq::tls::Certificate<'static>> = roots
        .certs
        .iter()
        .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
        .collect();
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
