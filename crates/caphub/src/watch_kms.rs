//! `caphub watch once`, the KMS part: W-KMS-1..6 from the ledger's watcher routes.
//!
//! - Ledger access: each run makes an ephemeral P-256 key in memory and a leaf
//!   (CN and DNS SAN `pb-watch-ops[.pb.internal]`, clientAuth, notBefore now−1 min, notAfter
//!   now+15 min), signed by the ops intermediate through `kms:Sign` (ECDSA_SHA_256); nothing is
//!   stored or reused. mTLS presents leaf + intermediate; the server is verified against the
//!   packaged ledger CA under its own name (`--ledger-server-name`), whatever SNI is sent: the
//!   URL host, or `--ledger-sni` when the ledger is reached through a name that routes by SNI.
//! - Records: GET /v1/watch/streams (with `settled_below`) and each stream's
//!   /records. Every box.record's BoxRecord is checked against record keys pinned from a verified
//!   attestation of an activated version (here: the live keys host), as `caphub verify stream`
//!   does; a record that fails is W-LED-9 and dropped; a version with no pin makes the KMS result
//!   partial (reported), never silently trusted.
//! - KeyCatalog (pb-watch): Exchange keys from CreateKey records; the passphrase key and the
//!   shared mode-A rule-book keys from box-config; each activated version's sealing key as the
//!   caller resolved it from the activation-era CloudTrail (`caphub_watch::sealing`
//!   cross-account DescribeKey is denied by the keys' own policy). Never from an event's
//!   own encryption context.
//! - Clocks: `ledger_head_at_ms` = MAX `at` over verified records with arrival < settled_below
//!   (all readable box streams); `trail_complete_until_ms` from the newest digest-verified log.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use caphub_s3::client::Creds;
use caphub_watch::alarm::{Alarm, AlarmId};
use caphub_watch::kms_match::{Clocks, Config};
use caphub_watch::records::{KeyCatalog, KeyClass, KmsCallRec, SentRec};
use caphub_watch::trail::TrailEvent;
use pb_formats::record::{BoxRecord, PinnedRecordKey};
use pb_releaselog::LogReport;

/// Leaf validity.
const LEAF_BACKDATE_MS: i64 = 60_000;
const LEAF_LIFETIME_MS: i64 = 15 * 60_000;
/// Bounds on what the ledger may make us read.
const MAX_STREAMS: usize = 10_000;
const MAX_RECORDS: usize = 200_000;
const MAX_PAGE: usize = 8 << 20;

/// No --ledger-url and no explicit disable is a failed run (exit 2).
pub const LEDGER_LEG_NOT_CONFIGURED: &str =
    "ledger leg not configured: pass --ledger-url, or --no-ledger-leg to run without it";
/// The status line (and stderr line) of a run whose ledger leg was disabled on purpose.
pub const LEDGER_LEG_DISABLED: &str =
    "W-KMS-1..6 not run: ledger leg disabled by --no-ledger-leg (coverage gap)";
/// The not_run line for box/door KMS events before watch-config `ledger_began_ms`: their records
/// are in an earlier ledger, so they are a named coverage gap, never a pass.
pub fn before_ledger_status(began_ms: i64, n: usize) -> String {
    format!(
        "W-KMS-1/3 not run for {n} box/door event(s) before ledger_began_ms {began_ms} (records in an earlier ledger): coverage gap"
    )
}
/// watch-config `record_signers` → pins (see `caphub_verify::boxfile::pin_from_signer`). Any
/// signer that does not verify fails the run (exit 2): a config entry is never silently dropped.
pub fn historic_pins(
    signers: &[pb_formats::api::RecordSigner],
    roots: &[Vec<u8>],
    log: &LogReport,
) -> Result<Vec<PinnedRecordKey>, String> {
    signers
        .iter()
        .enumerate()
        .map(|(i, s)| {
            caphub_verify::boxfile::pin_from_signer(s, roots, log).map_err(|e| {
                format!(
                    "watch-config: record_signers[{i}] (record key {}) does not verify: {e}",
                    caphub_verify::cli::clean(&s.pinned.record_key_id.0)
                )
            })
        })
        .collect()
}

/// The activation window a record of `pcr0` dated `at` may speak for:
/// - None: the version has exactly one period and it is still open (never switched off), so its
///   records are unbounded, as before historic pins existed;
/// - Some((from, to)): the version was switched off at some point (closed now, or off and back
///   on): the period containing `at`, `to` None if that period is still open;
/// - Some((i64::MAX, Some(i64::MIN))), an empty window: `at` lies in no period, or the version has
///   no periods at all. Such a record explains nothing (read_ledger also drops it as W-LED-9).
///
/// The window bounds the KMS EVENT a record may explain, by the event's own CloudTrail time (in
/// kms_match), because `at` is set by the box and a switched-off key could back-date it.
pub fn validity(log: &LogReport, pcr0: &str, at: i64) -> Option<(i64, Option<i64>)> {
    const EMPTY: (i64, Option<i64>) = (i64::MAX, Some(i64::MIN));
    let Some(ps) = log.box_version_periods.get(pcr0) else {
        return Some(EMPTY);
    };
    if let [(_, None)] = ps.as_slice() {
        return None;
    }
    Some(
        ps.iter()
            .copied()
            .find(|(from, to)| *from <= at && to.is_none_or(|t| at < t))
            .unwrap_or(EMPTY),
    )
}

/// Whether `t` lies in the window (None: unbounded).
pub fn in_validity(w: Option<(i64, Option<i64>)>, t: i64) -> bool {
    w.is_none_or(|(from, to)| from <= t && to.is_none_or(|u| t < u))
}

/// (+ amendment 75e2345): the switch-edge allowances. For each verified KmsCall
/// record of a switched-off version `P` that read_ledger dropped (dated after one of P's periods
/// closed): the window starts at that close (the off_switch's S3 time) and ends at the EARLIEST of
/// (a) the first verified record of ANY other version dated from the close on (the successor's
///     first record, or sooner; security review: not a chosen successor, which P's own `at`
///     could steer to one that never records),
/// (b) P's own next activation after the close, and
/// (c) the first successful CloudTrail PutKeyPolicy, from the start of the closed period on, of a
///     box-key policy (one with a PCR0 condition) that no longer accepts P (one before the close
///     leaves an empty window).
/// With no such other-version record yet, nothing has taken over: no allowance (a HALT). The
/// record's own `at` must lie in the window too.
pub fn switch_edges(
    log: &LogReport,
    live_records: &[(String, i64)],
    dropped: &[(String, KmsCallRec)],
    events: &[TrailEvent],
) -> Vec<caphub_watch::kms_match::SwitchEdge> {
    let mut out = Vec::new();
    for (p, rec) in dropped {
        let Some(periods) = log.box_version_periods.get(p) else {
            continue;
        };
        let Some((start, from)) = periods
            .iter()
            .filter_map(|(f, to)| to.map(|t| (*f, t)))
            .filter(|(_, t)| *t <= rec.at_ms)
            .max_by_key(|(_, t)| *t)
        else {
            continue;
        };
        let Some(taken_over) = live_records
            .iter()
            .filter(|(r, at)| r != p && *at >= from)
            .map(|(_, at)| *at)
            .min()
        else {
            continue;
        };
        let reactivated = periods
            .iter()
            .map(|(f, _)| *f)
            .filter(|f| *f > from)
            .min()
            .unwrap_or(i64::MAX);
        let narrowed = events
            .iter()
            .filter(|e| {
                e.event_name == "PutKeyPolicy"
                    && e.error_code.is_none()
                    && e.event_time_ms >= start
                    && e.policy_pcr0s
                        .as_ref()
                        .is_some_and(|ps| !ps.iter().any(|x| x.eq_ignore_ascii_case(p)))
            })
            .map(|e| e.event_time_ms)
            .min()
            .unwrap_or(i64::MAX);
        let until = taken_over.min(reactivated).min(narrowed);
        if rec.answered() && from <= rec.at_ms && rec.at_ms < until {
            out.push(caphub_watch::kms_match::SwitchEdge {
                pcr0: p.clone(),
                aws_request_id: rec.aws_request_id.clone(),
                op: rec.op.clone(),
                from_ms: from,
                until_ms: until,
            });
        }
    }
    out
}

/// A CreateKey record of a closed period: (key ARN, key_ref, its window, its aws_request_id).
pub type ClosedCreate = (String, String, Option<(i64, Option<i64>)>, String);

/// A closed period's CreateKey record adds its key only when CloudTrail shows the box role
/// created that key, by the record's own request id, inside the period (security review: else a
/// switched-off key could claim a key someone else created). Unconfirmed: left out, so its use
/// alarms (fail closed). A key already catalogued keeps its class.
pub fn catalog_closed_creates(
    cfg: &caphub_watch::kms_match::Config,
    events: &[TrailEvent],
    closed_creates: Vec<ClosedCreate>,
    catalog: &mut KeyCatalog,
) {
    for (arn, kr, w, rid) in closed_creates {
        let confirmed = events.iter().any(|e| {
            e.event_name == "CreateKey"
                && e.error_code.is_none()
                && caphub_watch::kms_match::is_box_call(cfg, e)
                && !rid.is_empty()
                && e.request_id.as_deref() == Some(rid.as_str())
                && e.created_key_arn.as_deref() == Some(arn.as_str())
                && in_validity(w, e.event_time_ms)
        });
        if confirmed {
            catalog
                .keys
                .entry(arn)
                .or_insert(KeyClass::Exchange { key_ref: kr });
        }
    }
}

/// watch-config `ledger_began_ms` may not lie after the earliest record of the ledger the watcher
/// reads (`first_at`): that ledger demonstrably covers time before it.
pub fn check_ledger_began(began: Option<i64>, first_at: Option<i64>) -> Result<(), String> {
    match (began, first_at) {
        (Some(b), Some(f)) if b > f => Err(format!(
            "watch-config: ledger_began_ms {b} is after the ledger's earliest record ({f}): refusing to exempt events this ledger covers"
        )),
        _ => Ok(()),
    }
}
/// The W-LED checks `read_ledger` runs when the ledger leg runs (named in the summary's `ran`).
pub const LEDGER_LEG_LED_CHECKS: [&str; 2] = ["W-LED-1", "W-LED-9"];

#[derive(Debug, clap::Args)]
pub struct KmsArgs {
    /// The ledger's watcher API, e.g. https://watch.ledger.pb.internal:8446. Without it (and
    /// without --no-ledger-leg) the run fails: an unconfigured leg never passes silently.
    #[arg(long)]
    ledger_url: Option<String>,
    /// Run without the ledger leg (W-KMS-1..6, W-LED-*) on purpose. Logged on every run as a
    /// coverage gap (stderr and the summary's not_run); never the default.
    #[arg(long, conflicts_with = "ledger_url")]
    no_ledger_leg: bool,
    /// The name the ledger's server certificate must carry.
    #[arg(long, default_value = "ledger.pb.internal")]
    ledger_server_name: String,
    /// TLS SNI and HTTP Host for the ledger when they differ from the URL host, e.g.
    /// watch.ledger.pb.internal behind a public name that routes by SNI. Verification stays
    /// on --ledger-server-name.
    #[arg(long)]
    ledger_sni: Option<String>,
    /// PEM of the ledger CA (packaged).
    #[arg(long)]
    ledger_ca: Option<PathBuf>,
    /// PEM of the ops watcher intermediate (packaged; pathLen 0, nameConstraints).
    #[arg(long)]
    intermediate_cert: Option<PathBuf>,
    /// KMS key ARN of the intermediate's signing key (kms:Sign, ECDSA_SHA_256).
    #[arg(long)]
    leaf_signing_key: Option<String>,
    /// The keys host whose live attestation pins the current version's record key.
    #[arg(long, default_value = "keys.capcore.dev")]
    keys_host: String,
    /// Where to connect for --keys-host (host:port), when its name does not resolve there; TLS is
    /// still verified as --keys-host and it is still the HTTP Host. E.g. the dev-only box on
    /// dev-only-box-int: the dev-only box mTLS name, port 5000.
    #[arg(long)]
    keys_connect: Option<String>,
    /// DEV-ONLY LOG ONLY (refused for every log of this build): send the leaf's kms:Sign (the
    /// only AWS call of a directory --trail run) to this https://host[:port] (the aws-gate, e.g.
    /// https://aws:4443), trusting ONLY --aws-endpoint-ca. S3-mode reads and CloudTrail
    /// ListPublicKeys still go to AWS (S3 mode is not used on dev-only). Named first and last on stderr, in the summary and as a not_run gap.
    #[arg(long, requires = "aws_endpoint_ca")]
    pub(crate) aws_endpoint: Option<String>,
    /// The only CA trusted for --aws-endpoint (PEM).
    #[arg(long, requires = "aws_endpoint")]
    pub(crate) aws_endpoint_ca: Option<PathBuf>,
    /// The parsed --aws-endpoint (set by `watch::run` after the dev-only check, read once).
    #[arg(skip)]
    pub(crate) endpoint: Option<caphub_s3::aws_json::Endpoint>,
    /// (l.1073): the ledger's PUBLIC STORE, a directory (a read-only mount) or an
    /// https:// base (staging: the public bucket + its key prefix). Every served box record that
    /// names an epoch is checked against the signed epoch root there. Without it the inclusion
    /// check is a named not_run gap, never a pass.
    #[arg(long, requires = "ledger_root_pin_file")]
    pub(crate) public_store: Option<String>,
    /// The ledger root-key pin (LedgerRootKeyPin JSON) the epoch roots are
    /// verified under. No pin is built into this release yet, so a file is the only source; it is
    /// named "pin: FILE <sha256>, not the built-in pin" first and last, as `verify stream` does.
    #[arg(long, requires = "public_store")]
    pub(crate) ledger_root_pin_file: Option<PathBuf>,
    /// The --ledger-root-pin-file pin, read and checked once by `watch::run`.
    #[arg(skip)]
    pub(crate) ledger_pin: Option<pb_formats::ledger::LedgerRootKeyPin>,
}

impl KmsArgs {
    /// True when the KMS part is asked for (`--ledger-url`).
    pub fn enabled(&self) -> bool {
        self.ledger_url.is_some()
    }
}

/// What the KMS part produced.
pub struct KmsOutcome {
    pub alarms: Vec<Alarm>,
    /// "ran", or why not / what was partial.
    pub status: Vec<String>,
    pub records: usize,
    pub pending: usize,
    pub matched: usize,
    /// The KMS part could not complete (the run exits 2 unless it halts); `alarms` still holds
    /// everything found before the failure.
    pub failed: bool,
}

fn led9(subject: String, detail: String) -> Alarm {
    Alarm {
        id: AlarmId::Led9,
        subject,
        detail,
        halt: None,
    }
}

/// "aws" for the built-in AWS Nitro root, else "config" (a non-AWS root named by
/// the signed box config, dev-only log only).
pub(crate) fn attestation_root_kind(r: &caphub_verify::attroot::AttestationRoot) -> &'static str {
    if r.aws {
        "aws"
    } else {
        "config"
    }
}

/// rcgen signer backed by `kms:Sign` on the intermediate's key.
struct KmsSigner<'a> {
    endpoint: Option<&'a caphub_s3::aws_json::Endpoint>,
    creds: &'a Creds,
    region: &'a str,
    key_arn: &'a str,
    /// The intermediate's public key: the uncompressed EC point from its SPKI.
    public_point: Vec<u8>,
    timeout: Duration,
}

impl rcgen::PublicKeyData for KmsSigner<'_> {
    fn der_bytes(&self) -> &[u8] {
        &self.public_point
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for KmsSigner<'_> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let fail = |e: String| rcgen::Error::RemoteKeyError.tap(e);
        let v = caphub_s3::aws_json::call_via(
            self.endpoint,
            self.creds,
            self.region,
            "kms",
            "TrentService.Sign",
            &serde_json::json!({
                "KeyId": self.key_arn,
                "Message": base64::engine::general_purpose::STANDARD.encode(msg),
                "MessageType": "RAW",
                "SigningAlgorithm": "ECDSA_SHA_256",
            }),
            self.timeout,
        )
        .map_err(fail)?;
        let sig = v
            .get("Signature")
            .and_then(|s| s.as_str())
            .ok_or_else(|| fail("kms Sign: no Signature".into()))?;
        base64::engine::general_purpose::STANDARD
            .decode(sig)
            .map_err(|_| fail("kms Sign: Signature is not base64".into()))
    }
}

/// Reports a remote-signing failure on stderr (rcgen's error carries no text).
trait Tap {
    fn tap(self, why: String) -> Self;
}
impl Tap for rcgen::Error {
    fn tap(self, why: String) -> Self {
        eprintln!("ledger leaf: {}", caphub_verify::cli::clean(why));
        self
    }
}

/// The per-run client identity: the leaf (DER), the intermediate (DER) and the leaf's key.
struct Leaf {
    chain: Vec<rustls_pki_types::CertificateDer<'static>>,
    key: rustls_pki_types::PrivateKeyDer<'static>,
}

fn mint_leaf(
    endpoint: Option<&caphub_s3::aws_json::Endpoint>,
    creds: &Creds,
    region: &str,
    key_arn: &str,
    intermediate_pem: &str,
    now_ms: i64,
    timeout: Duration,
) -> Result<Leaf, String> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(intermediate_pem.as_bytes())
        .map_err(|_| "intermediate: not PEM".to_string())?;
    let inter = pem
        .parse_x509()
        .map_err(|_| "intermediate: not a certificate".to_string())?;
    let public_point = inter.public_key().subject_public_key.data.to_vec();
    let signer = KmsSigner {
        endpoint,
        creds,
        region,
        key_arn,
        public_point,
        timeout,
    };
    build_leaf(intermediate_pem, signer, now_ms)
}

/// The leaf certificate under `intermediate_pem`, signed by `signer` (KMS in production).
fn build_leaf<S: rcgen::SigningKey>(
    intermediate_pem: &str,
    signer: S,
    now_ms: i64,
) -> Result<Leaf, String> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(intermediate_pem.as_bytes())
        .map_err(|_| "intermediate: not PEM".to_string())?;
    let issuer = rcgen::Issuer::from_ca_cert_pem(intermediate_pem, signer)
        .map_err(|e| format!("intermediate: {e}"))?;
    // A fresh key every run, in memory only.
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("leaf key: {e}"))?;
    let mut p = rcgen::CertificateParams::new(vec!["pb-watch-ops.pb.internal".to_string()])
        .map_err(|e| format!("leaf: {e}"))?;
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name
        .push(rcgen::DnType::CommonName, "pb-watch-ops");
    p.is_ca = rcgen::IsCa::ExplicitNoCa;
    p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let t = |ms: i64| {
        time::OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000))
            .map_err(|_| "leaf: time out of range".to_string())
    };
    p.not_before = t(now_ms - LEAF_BACKDATE_MS)?;
    p.not_after = t(now_ms + LEAF_LIFETIME_MS)?;
    let mut serial = [0u8; 16];
    aws_lc_rs::rand::fill(&mut serial).map_err(|_| "no randomness".to_string())?;
    serial[0] &= 0x7f;
    p.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    let cert = p
        .signed_by(&leaf_key, &issuer)
        .map_err(|e| format!("leaf: signing failed: {e}"))?;
    Ok(Leaf {
        chain: vec![
            cert.der().clone(),
            rustls_pki_types::CertificateDer::from(pem.contents.clone()),
        ],
        key: rustls_pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    })
}

/// Verifies the ledger's certificate as `name` (not the SNI) against the packaged CA.
#[derive(Debug)]
struct AsName {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    name: rustls_pki_types::ServerName<'static>,
}

impl rustls::client::danger::ServerCertVerifier for AsName {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _sni: &rustls_pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, &self.name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn tls_config(
    ca_pem: &[u8],
    server_name: &str,
    leaf: Leaf,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pki_types::pem::PemObject::pem_slice_iter(ca_pem) {
        let c: rustls_pki_types::CertificateDer<'static> =
            c.map_err(|_| "ledger CA: not PEM certificates".to_string())?;
        roots.add(c).map_err(|e| format!("ledger CA: {e}"))?;
    }
    if roots.is_empty() {
        return Err("ledger CA: no certificate".into());
    }
    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|e| format!("ledger CA: {e}"))?;
    let name = rustls_pki_types::ServerName::try_from(server_name.to_string())
        .map_err(|_| "--ledger-server-name is not a name".to_string())?;
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AsName { inner, name }))
        .with_client_auth_cert(leaf.chain, leaf.key)
        .map_err(|e| format!("client identity: {e}"))?;
    Ok(Arc::new(cfg))
}

fn get_json(
    ep: &caphub_verify::ct::Endpoint,
    cfg: &Arc<rustls::ClientConfig>,
    path: &str,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let (status, _, body) = caphub_verify::ct::request(ep, cfg, path, "", timeout, MAX_PAGE)
        .map_err(|e| e.to_string())?;
    if status != 200 {
        return Err(format!("ledger {path}: HTTP {status}"));
    }
    serde_json::from_slice(&body).map_err(|_| format!("ledger {path}: not JSON"))
}

/// One `/v1/watch/streams` page (pb-ledger watch.go): its rows are appended to
/// `streams` (refs 64 lowercase hex, strictly increasing across all pages); returns the page's
/// `settled_below` and, when there is more, the cursor, which must be base64url of this page's
/// last ref (so a page with a cursor is non-empty and paging always advances).
fn stream_page(
    v: &serde_json::Value,
    streams: &mut Vec<(String, u64)>,
) -> Result<(u64, Option<String>), String> {
    let settled = v
        .get("settled_below")
        .and_then(|x| x.as_u64())
        .ok_or("ledger: no settled_below")?;
    let rows = v
        .get("streams")
        .and_then(|x| x.as_array())
        .ok_or("ledger: no streams")?;
    for row in rows {
        let r = row
            .get("stream_ref")
            .and_then(|x| x.as_str())
            .filter(|r| is_stream_ref(r))
            .ok_or("ledger: a stream_ref that is not 64 lowercase hex")?;
        if streams.last().is_some_and(|(p, _)| p.as_str() >= r) {
            return Err("ledger: stream refs not strictly increasing".into());
        }
        let latest = row
            .get("latest_seq")
            .and_then(|x| x.as_u64())
            .ok_or("ledger: a stream without latest_seq")?;
        streams.push((r.to_string(), latest));
    }
    if streams.len() > MAX_STREAMS {
        return Err("ledger: too many streams".into());
    }
    match v.get("next_cursor") {
        None | Some(serde_json::Value::Null) => Ok((settled, None)),
        Some(c) => {
            let c = c.as_str().ok_or("ledger: stream cursor is not a string")?;
            let last = match (rows.last(), streams.last()) {
                (Some(_), Some(l)) => l,
                _ => return Err("ledger: a stream page with a cursor but no streams".into()),
            };
            let want = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(hex::decode(&last.0).map_err(|_| "ledger: odd ref")?);
            if c != want {
                return Err("ledger: stream cursor is not the page's last ref".into());
            }
            Ok((settled, Some(want)))
        }
    }
}

/// A records page: its box records (seq, row), how many rows it had, and the next `from_seq`.
type RecordsPage<'v> = (Vec<(u64, &'v serde_json::Value)>, usize, Option<u64>);

/// One `/v1/watch/streams/{ref}/records` page from `from`: every record's seq must follow on from
/// `from` without a gap, repeat or reorder, never past the stream's `latest`. Returns the box
/// records (seq, row), how many rows were read, and the next `from_seq` (the cursor is that number
/// as a decimal string, and only on a non-empty page); without a cursor the stream must end at
/// `latest`. A ledger that omits or relabels records cannot hide one this way.
fn records_page<'v>(
    v: &'v serde_json::Value,
    sref: &str,
    from: u64,
    latest: u64,
) -> Result<RecordsPage<'v>, String> {
    // Never more seqs than this run may read: also keeps `latest + 1` from overflowing.
    if latest > MAX_RECORDS as u64 {
        return Err(format!(
            "ledger: stream {sref} lists latest_seq {latest}, more than this run reads"
        ));
    }
    let recs = v
        .get("records")
        .and_then(|x| x.as_array())
        .ok_or("ledger: no records")?;
    let mut expect = from;
    let mut rows = Vec::new();
    for r in recs {
        let seq = r.get("seq").and_then(|x| x.as_u64()).unwrap_or(0);
        if seq != expect || seq > latest {
            return Err(format!(
                "ledger: stream {sref} served seq {seq} where {expect} was due"
            ));
        }
        expect += 1;
        if r.get("other").and_then(|x| x.as_bool()) != Some(true) {
            rows.push((seq, r));
        }
    }
    match v.get("next_cursor") {
        None | Some(serde_json::Value::Null) => {
            if expect != latest + 1 {
                return Err(format!(
                    "ledger: stream {sref} ended at seq {} but lists latest_seq {latest}",
                    expect - 1
                ));
            }
            Ok((rows, recs.len(), None))
        }
        Some(c) => {
            if recs.is_empty() || c.as_str() != Some(expect.to_string().as_str()) || expect > latest
            {
                return Err(format!("ledger: stream {sref}: bad records cursor"));
            }
            Ok((rows, recs.len(), Some(expect)))
        }
    }
}

/// Verified records by the box's own (boot_id, seq). The same record copied into several
/// streams is one record; a different record claiming the same (boot, seq) is W-LED-1 (a repeat
/// within a boot) and is not used, so duplicates never reach the matcher (where a shared nonce
/// would force a HALT All).
type Verified = BTreeMap<(String, u64), (String, BoxRecord)>;

fn merge_record(verified: &mut Verified, sref: &str, rec: BoxRecord) -> Option<Alarm> {
    let id = (rec.boot_id.0.clone(), rec.seq);
    match verified.get(&id) {
        Some((_, prev)) if prev == &rec => None,
        Some(_) => Some(Alarm {
            id: AlarmId::Led1,
            subject: format!("boot {} seq {}", caphub_verify::cli::clean(&id.0), id.1),
            detail: "two different records for one box seq".into(),
            halt: None,
        }),
        None => {
            verified.insert(id, (sref.to_string(), rec));
            None
        }
    }
}

/// A stream_ref as the ledger serves it: 64 lowercase hex.
fn is_stream_ref(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// What the ledger read established.
struct LedgerRead {
    verified: Verified,
    /// MAX `at` over verified records below settled_below (i64::MIN when none).
    head_at: i64,
    /// Activated box versions whose records could not be checked (no record-key pin).
    unpinned: BTreeMap<String, usize>,
    /// Verified KmsCall records of a switched-off version dated outside its periods (W-LED-9,
    /// dropped): the only basis for a switch-edge allowance.
    dropped_kms: Vec<(String, KmsCallRec)>,
    /// Every served box record that names an epoch: its inclusion claim, checked
    /// against the public store's signed roots by `check_inclusion_claims`. A record that names
    /// an epoch but whose tag/leaf/idx is unreadable is a W-LED-12 alarm here, never skipped.
    claims: Vec<caphub_verify::ledger::public::Claim>,
}

/// Reads every box stream through `fetch` (a GET of a watcher-route path, answered as JSON) and
/// judges what it can: the paging contract, each record's box version (activated in `log`, the
/// same within a boot) and signature (against `pins`), duplicates and per-boot seq gaps. Alarms
/// go to `alarms` as they are found, so an error later in the read never drops them.
fn read_ledger(
    fetch: &mut dyn FnMut(&str) -> Result<serde_json::Value, String>,
    pins: &[PinnedRecordKey],
    log: &LogReport,
    alarms: &mut Vec<Alarm>,
) -> Result<LedgerRead, String> {
    let mut boot_pcrs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // Streams: refs are 64 lowercase hex in strictly increasing order; a page
    // with a next cursor is non-empty and the cursor is base64url of its last ref.
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut streams: Vec<(String, u64)> = Vec::new();
    let mut settled: Option<u64> = None;
    let mut cursor: Option<String> = None;
    loop {
        let path = match &cursor {
            Some(c) => format!("/v1/watch/streams?cursor={c}"),
            None => "/v1/watch/streams".into(),
        };
        let v = fetch(&path)?;
        let (s, next) = stream_page(&v, &mut streams)?;
        settled = Some(settled.map_or(s, |p| p.min(s)));
        match next {
            None => break,
            Some(c) => cursor = Some(c),
        }
    }
    let settled = settled.unwrap_or(0);

    // Records of each stream: seqs contiguous from 1 to its latest_seq; the cursor is the next seq.
    let mut verified: Verified = BTreeMap::new();
    let mut head_at = i64::MIN;
    let mut total = 0usize;
    let mut unpinned: BTreeMap<String, usize> = BTreeMap::new();
    let mut dropped_kms: Vec<(String, KmsCallRec)> = Vec::new();
    let mut claims = Vec::new();
    for (sref, latest) in &streams {
        let mut from = 1u64;
        loop {
            let v = fetch(&format!("/v1/watch/streams/{sref}/records?from_seq={from}"))?;
            let (rows, read, next) = records_page(&v, sref, from, *latest)?;
            total += read;
            if total > MAX_RECORDS {
                return Err("ledger: too many records".into());
            }
            for (seq, r) in rows {
                let arrival = r
                    .get("arrival")
                    .and_then(|x| x.as_u64())
                    .unwrap_or(u64::MAX);
                let subject = format!("stream {sref} seq {seq}");
                match claim_of(&subject, r) {
                    Ok(Some(c)) => claims.push(c),
                    Ok(None) => {}
                    Err(e) => alarms.push(Alarm {
                        id: AlarmId::Led12,
                        subject: subject.clone(),
                        detail: e,
                        halt: None,
                    }),
                }
                let rec: Option<BoxRecord> = r
                    .get("event_jcs_b64u")
                    .and_then(|x| x.as_str())
                    .and_then(|s| b64.decode(s).ok())
                    .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                    .and_then(|e| e.pointer("/payload/record").cloned())
                    .and_then(|x| serde_json::from_value(x).ok());
                let Some(rec) = rec else {
                    alarms.push(led9(
                        subject,
                        "box.record without a readable BoxRecord".into(),
                    ));
                    continue;
                };
                // A boot runs exactly one box version: note every PCR0 its records name.
                boot_pcrs
                    .entry(rec.boot_id.0.clone())
                    .or_default()
                    .insert(rec.box_pcr0.clone());
                // A record of a box version the verified log never activated is forged or
                // misplaced: an alarm, never merely "partial" (a ledger could otherwise swap a
                // boot's last record for one naming a made-up PCR0).
                if !log.activations.iter().any(|a| a.pcr0 == rec.box_pcr0) {
                    alarms.push(led9(
                        subject,
                        format!(
                            "record names box version {}, which the release log never activated",
                            caphub_verify::cli::clean(&rec.box_pcr0)
                        ),
                    ));
                    continue;
                }
                if !pins.iter().any(|p| p.pcr0 == rec.box_pcr0) {
                    *unpinned.entry(rec.box_pcr0.clone()).or_default() += 1;
                    continue;
                }
                if let Err(e) = caphub_verify::boxfile::verify_box_record(&rec, pins) {
                    alarms.push(led9(
                        subject,
                        format!("record does not verify with the pinned key: {e}"),
                    ));
                    continue;
                }
                // (security reviews): a version that was ever switched off
                // (closed now, or off and back on) counts only for records dated inside one of
                // its activation periods (else W-LED-9, dropped). `at` is box-set, so this alone
                // bounds nothing: the binding bound is `validity` (the containing period), checked
                // in kms_match against each KMS event's own AWS time on both match paths. Records
                // of a closed period also never define `sent` orders or W-KMS-4 answers, and add
                // an exchange key only when its CreateKey event lies in the period.
                if !in_validity(validity(log, &rec.box_pcr0, rec.at), rec.at) {
                    alarms.push(led9(
                        subject,
                        format!(
                            "record of box version {} dated {} lies outside its activation periods (switched off)",
                            caphub_verify::cli::clean(&rec.box_pcr0),
                            rec.at
                        ),
                    ));
                    // Kept aside (never matched as a record): the switch rule may still turn its
                    // call from a HALT into an Alarm, inside the switch-edge window only.
                    if let Some(c) = KmsCallRec::from_record(sref, &rec) {
                        if !dropped_kms
                            .iter()
                            .any(|(_, d)| d.boot_id == c.boot_id && d.seq == c.seq)
                        {
                            dropped_kms.push((rec.box_pcr0.clone(), c));
                        }
                    }
                    continue;
                }
                if arrival < settled {
                    head_at = head_at.max(rec.at);
                }
                // The same box record copied into several streams is one record; two different
                // records claiming one (boot, seq) is W-LED-1.
                if let Some(a) = merge_record(&mut verified, sref, rec) {
                    alarms.push(a);
                }
            }
            match next {
                None => break,
                Some(n) => from = n,
            }
        }
    }
    // Per boot, the box's own seqs leave no gap.
    let mut by_boot: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    for (boot, seq) in verified.keys() {
        by_boot.entry(boot.as_str()).or_default().push(*seq);
    }
    for (boot, seqs) in &by_boot {
        if let Some(w) = seqs.windows(2).find(|w| w[1] != w[0] + 1) {
            alarms.push(Alarm {
                id: AlarmId::Led1,
                subject: format!("boot {boot}"),
                detail: format!("box seq gap: {} then {}", w[0], w[1]),
                halt: None,
            });
        }
    }
    for (boot, pcrs) in &boot_pcrs {
        if pcrs.len() > 1 {
            alarms.push(led9(
                format!("boot {}", caphub_verify::cli::clean(boot)),
                format!(
                    "records of one boot name {} box versions (a boot runs one)",
                    pcrs.len()
                ),
            ));
        }
    }
    Ok(LedgerRead {
        verified,
        head_at,
        unpinned,
        dropped_kms,
        claims,
    })
}

/// The inclusion claim of one served row, if it names an epoch (`Ok(None)` = still pending).
fn claim_of(
    subject: &str,
    r: &serde_json::Value,
) -> Result<Option<caphub_verify::ledger::public::Claim>, String> {
    let Some(epoch) = r.get("epoch").filter(|e| !e.is_null()) else {
        return Ok(None);
    };
    let h = |k: &str| {
        r.get(k)
            .and_then(|x| x.as_str())
            .and_then(caphub_verify::ledger::core::parse_hash)
            .ok_or_else(|| format!("{subject}: {k} is not 0x + 64 hex"))
    };
    Ok(Some(caphub_verify::ledger::public::Claim {
        subject: subject.to_string(),
        epoch: epoch
            .as_u64()
            .filter(|n| *n >= 1)
            .ok_or_else(|| format!("{subject}: epoch is not a positive integer"))?,
        idx: r
            .get("idx")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| format!("{subject}: no idx"))?,
        tag: h("tag")?,
        leaf: h("leaf")?,
    }))
}

/// (l.1073): every served box record that names an epoch is checked against the
/// public store: root signature under the pin, leaf set by the signed hash, the pair at idx. A
/// refuted claim (forged or foreign root, wrong pin, edited leaf set, other pair) is W-LED-12; a
/// not-yet-published epoch is a named status (never a pass). Returns (proven, status lines).
pub(crate) fn check_inclusion_claims(
    store: &caphub_verify::ledger::public::Store,
    pin: &pb_formats::ledger::LedgerRootKeyPin,
    claims: &[caphub_verify::ledger::public::Claim],
    alarms: &mut Vec<Alarm>,
) -> Result<(usize, Vec<String>), String> {
    use caphub_verify::ledger::public::{Checker, Fail};
    let mut ck = Checker::new(store, pin)?;
    let mut proven = 0usize;
    let mut missing: BTreeMap<String, usize> = BTreeMap::new();
    for c in claims {
        match ck.check(c) {
            Ok(()) => proven += 1,
            Err(Fail::Bad(e)) => alarms.push(Alarm {
                id: AlarmId::Led12,
                subject: c.subject.clone(),
                detail: format!("not in the signed epoch root: {e}"),
                halt: None,
            }),
            Err(Fail::Missing(e)) => *missing.entry(e).or_default() += 1,
        }
    }
    let mut status: Vec<String> = missing
        .into_iter()
        .map(|(e, n)| format!("W-LED-12 inclusion: {n} record(s) not yet provable: {e}"))
        .collect();
    let max = claims.iter().map(|c| c.epoch).max().unwrap_or(0);
    if max > 0 {
        ck.load_through(max);
        match ck.anchor_chain() {
            Some(Ok(())) => {}
            Some(Err(Fail::Bad(e) | Fail::Missing(e))) => alarms.push(Alarm {
                id: AlarmId::Led12,
                subject: "anchor-hash chain".into(),
                detail: e,
                halt: None,
            }),
            None => status.push(format!(
                "W-LED-12 anchor-hash chain not checked (an epoch in 1..={max} is not verified)"
            )),
        }
    }
    status.push(
        "W-LED-12 leaf recompute not possible (salt and prev are not served to pb-watch); \
         on-chain anchor not read"
            .into(),
    );
    Ok((proven, status))
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    k: &KmsArgs,
    bc: &serde_json::Value,
    log: &LogReport,
    events: &[TrailEvent],
    trail_complete_until_ms: i64,
    now_ms: i64,
    timeout: Duration,
    str_of: &dyn Fn(&[&str]) -> Result<String, String>,
    sealing: &BTreeMap<String, String>,
    ledger_began_ms: Option<i64>,
    sealing_pins: &[caphub_watch::sealing::SealingPin],
    record_signers: &[pb_formats::api::RecordSigner],
    att_root: &caphub_verify::attroot::AttestationRoot,
) -> KmsOutcome {
    // Alarms and statuses are collected into lists owned here, so an error part-way (a stream
    // that fails after another raised W-LED-9) can never drop what was already found.
    let mut alarms = Vec::new();
    let mut status = Vec::new();
    let r = run_inner(
        k,
        bc,
        log,
        events,
        trail_complete_until_ms,
        now_ms,
        timeout,
        str_of,
        sealing,
        ledger_began_ms,
        sealing_pins,
        record_signers,
        att_root,
        &mut alarms,
        &mut status,
    );
    outcome_of(r, alarms, status)
}

/// The KMS part's outcome from `run_inner`'s result: an error, or any record that could not be
/// checked (`unverified`), makes it `failed`; the alarms collected so far are always kept.
pub(crate) fn outcome_of(
    r: Result<(usize, usize, usize, bool), String>,
    alarms: Vec<Alarm>,
    mut status: Vec<String>,
) -> KmsOutcome {
    let (records, pending, matched, failed) = match r {
        Ok((rc, p, m, unverified)) => (rc, p, m, unverified),
        Err(e) => {
            status.push(format!(
                "W-KMS-1..6 could not run: {}",
                caphub_verify::cli::clean(e)
            ));
            (0, 0, 0, true)
        }
    };
    KmsOutcome {
        alarms,
        status,
        records,
        pending,
        matched,
        failed,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_inner(
    k: &KmsArgs,
    bc: &serde_json::Value,
    log: &LogReport,
    events: &[TrailEvent],
    trail_complete_until_ms: i64,
    now_ms: i64,
    timeout: Duration,
    str_of: &dyn Fn(&[&str]) -> Result<String, String>,
    sealing: &BTreeMap<String, String>,
    ledger_began_ms: Option<i64>,
    sealing_pins: &[caphub_watch::sealing::SealingPin],
    record_signers: &[pb_formats::api::RecordSigner],
    att_root: &caphub_verify::attroot::AttestationRoot,
    alarms: &mut Vec<Alarm>,
    status: &mut Vec<String>,
) -> Result<(usize, usize, usize, bool), String> {
    let Some(url) = &k.ledger_url else {
        // A watcher leg that is not configured fails loudly.
        if !k.no_ledger_leg {
            return Err(LEDGER_LEG_NOT_CONFIGURED.into());
        }
        eprintln!("caphub watch: {LEDGER_LEG_DISABLED}");
        status.push(LEDGER_LEG_DISABLED.into());
        return Ok((0, 0, 0, false));
    };
    let need = |o: &Option<PathBuf>, n: &str| o.clone().ok_or(format!("--ledger-url needs {n}"));
    let ca =
        std::fs::read(need(&k.ledger_ca, "--ledger-ca")?).map_err(|e| format!("ledger CA: {e}"))?;
    let inter = std::fs::read_to_string(need(&k.intermediate_cert, "--intermediate-cert")?)
        .map_err(|e| format!("intermediate: {e}"))?;
    let key_arn = k
        .leaf_signing_key
        .as_deref()
        .ok_or("--ledger-url needs --leaf-signing-key")?;
    let creds = Creds::from_env().ok_or("no AWS credentials in the environment")?;
    let region = str_of(&["aws", "region"])?;

    // Ledger session.
    let leaf = mint_leaf(
        k.endpoint.as_ref(),
        &creds,
        &region,
        key_arn,
        &inter,
        now_ms,
        timeout,
    )?;
    let cfg = tls_config(&ca, &k.ledger_server_name, leaf)?;
    let mut ep =
        caphub_verify::ct::Endpoint::parse(url).map_err(|e| format!("--ledger-url: {e}"))?;
    if let Some(sni) = &k.ledger_sni {
        ep = ep
            .with_sni(sni)
            .map_err(|_| "--ledger-sni: not a DNS name".to_string())?;
    }

    // Record keys: the live box's verified attestation (current version).
    // the root of the signed box config bound to the activated release.
    let roots = vec![att_root.der.clone()];
    let mut pins: Vec<PinnedRecordKey> = Vec::new();
    let mut nonce = [0u8; 32];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|_| "no randomness".to_string())?;
    match caphub_verify::live::fetch_attestation(
        &k.keys_host,
        443,
        k.keys_connect.as_deref(),
        &nonce,
        timeout,
    ) {
        Ok(f) => match caphub_verify::boxfile::pin_from_attestation(&f.response, &roots, log) {
            Ok(p) => pins.push(p),
            Err(e) => status.push(format!(
                "live attestation not usable for a record-key pin: {e}"
            )),
        },
        Err(e) => status.push(format!("live attestation not fetched: {e}")),
    }

    // Historic record keys (watch-config `record_signers`): the ledger's own pins of earlier boots,
    // so records of switched-off versions still in the window can be checked.
    // Each is re-verified like the live pin (Nitro chain at its own timestamp, user_data binding,
    // activated PCR0); the relay is untrusted, and a signer that fails refuses the run.
    let historic = historic_pins(record_signers, &roots, log)?;
    for p in historic {
        match pins.iter().find(|q| q.record_key_id == p.record_key_id) {
            None => pins.push(p),
            Some(q) if q.pcr0 == p.pcr0 => {}
            // One record key, two box versions: impossible for honest attestations; refuse.
            Some(q) => {
                return Err(format!(
                    "record key {} pinned for two box versions ({} and {})",
                    p.record_key_id.0, q.pcr0, p.pcr0
                ))
            }
        }
    }
    if pins.is_empty() {
        // No record key at all: nothing the ledger serves can be judged (fail closed, exit 2).
        return Err(format!(
            "no record-key pin (live attestation of {} unusable): W-KMS-1..6 cannot judge any record",
            k.keys_host
        ));
    }

    let read = {
        let mut fetch = |p: &str| get_json(&ep, &cfg, p, timeout);
        read_ledger(&mut fetch, &pins, log, alarms)?
    };
    // (l.1073): inclusion of every served box record that names an epoch, against
    // the signed epoch roots in the public store. Without --public-store it is a named gap.
    match (&k.public_store, &k.ledger_pin) {
        (Some(s), Some(pin)) => {
            let store = caphub_verify::ledger::public::Store::open(s, timeout)?;
            let (proven, lines) = check_inclusion_claims(&store, pin, &read.claims, alarms)?;
            status.push(format!(
                "W-LED-12 inclusion: {proven} of {} box record(s) naming an epoch proven against signed epoch roots",
                read.claims.len()
            ));
            if store.is_https() {
                status.push("public store read over https".into());
            } else {
                status.push(
                    "public store read from a directory: the https public-store path is not exercised here"
                        .into(),
                );
            }
            status.extend(lines);
        }
        _ => status.push(format!(
            "W-LED-12 inclusion NOT CHECKED: no --public-store / --ledger-root-pin-file ({} box record(s) name an epoch)",
            read.claims.len()
        )),
    }
    let (verified, head_at, unpinned, dropped_kms) =
        (read.verified, read.head_at, read.unpinned, read.dropped_kms);
    // A ledger_began_ms after this ledger's own first record would exempt events whose records ARE
    // here (security review): fail the run (exit 2) instead of narrowing the HALT.
    check_ledger_began(ledger_began_ms, verified.values().map(|(_, r)| r.at).min())?;
    let mut kms = Vec::new();
    let mut sent = Vec::new();
    let mut catalog = KeyCatalog::default();
    let mut closed_creates: Vec<ClosedCreate> = Vec::new();
    for (sref, rec) in verified.values() {
        // Records of a version ever switched off carry the window of their period (see
        // `validity`): kms_match lets them explain only events whose own AWS time lies in it.
        // Records of a CLOSED period never count as `sent` orders (nothing bounds those) and add
        // an exchange key only when that key's CreateKey CloudTrail event lies in the period.
        let w = validity(log, &rec.box_pcr0, rec.at);
        let closed = matches!(w, Some((_, Some(_))));
        if let Some(mut c) = KmsCallRec::from_record(sref, rec) {
            if let Some((from, to)) = w {
                c.valid_from_ms = Some(from);
                c.valid_until_ms = to;
            }
            if let (Some(arn), Some(kr), "CreateKey") = (&c.kms_key_arn, &c.key_ref, c.op.as_str())
            {
                if closed {
                    // Decided once the trail config is known (below).
                    closed_creates.push((arn.clone(), kr.clone(), w, c.aws_request_id.clone()));
                } else {
                    catalog.keys.insert(
                        arn.clone(),
                        KeyClass::Exchange {
                            key_ref: kr.clone(),
                        },
                    );
                }
            }
            kms.push(c);
        } else if let (Some(s), false) = (SentRec::from_record(rec), closed) {
            sent.push(s);
        }
    }
    for (p, n) in &unpinned {
        status.push(format!(
            "unverified: {n} record(s) of box version {p} could not be checked (no record-key pin)"
        ));
    }

    // Key catalog: box-config keys, then the sealing aliases.
    catalog.keys.insert(
        str_of(&["aws", "passphrase_key_arn"])?,
        KeyClass::Passphrase,
    );
    if let Some(arr) = bc
        .get("rulebook_mode_a_kms_arns")
        .and_then(|x| x.as_array())
    {
        for a in arr.iter().filter_map(|x| x.as_str()) {
            catalog.keys.insert(a.to_string(), KeyClass::RuleBookShared);
        }
    }
    let account = str_of(&["aws", "account_id"])?;
    // Sealing keys as resolved from the activation-era CloudTrail; a version
    // left unresolved is reported by the caller and its Decrypts take the unknown-key path.
    catalog
        .keys
        .extend(sealing.keys().map(|arn| (arn.clone(), KeyClass::Sealing)));

    let cfg = Config {
        box_accounts: vec![account],
        box_role_arns: vec![str_of(&["aws", "role_arn"])?],
        key_admin_role_arns: vec![str_of(&["aws", "key_admin_role_arn"])?],
        door_role_arns: vec![str_of(&["aws", "door_role_arn"])?],
        ledger_began_ms,
        sealing_pins: sealing_pins.to_vec(),
        ..Config::default()
    };
    let live: Vec<(String, i64)> = verified
        .values()
        .map(|(_, r)| (r.box_pcr0.clone(), r.at))
        .collect();
    let cfg = Config {
        switch_edges: switch_edges(log, &live, &dropped_kms, events),
        ..cfg
    };
    catalog_closed_creates(&cfg, events, closed_creates, &mut catalog);
    let clocks = Clocks {
        now_ms,
        ledger_head_at_ms: if head_at == i64::MIN { 0 } else { head_at },
        trail_complete_until_ms,
    };
    let report = caphub_watch::kms_match::check(&cfg, &catalog, events, &kms, &sent, clocks);
    alarms.extend(report.alarms);
    if status.is_empty() {
        status.push("ran".into());
    }
    if let (Some(b), false) = (ledger_began_ms, report.before_ledger.is_empty()) {
        status.push(before_ledger_status(b, report.before_ledger.len()));
    }
    // Any record that could not be checked keeps the run from passing (exit 2): a ledger could
    // otherwise slip garbage in under an old activated version.
    Ok((
        kms.len() + sent.len(),
        report.pending.len(),
        report.matched,
        !unpinned.is_empty(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test intermediate (CA, pathLen 0) and its key, signing in place of KMS.
    fn intermediate() -> (String, rcgen::KeyPair) {
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "pb-watch-ops intermediate");
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        (p.self_signed(&k).unwrap().pem(), k)
    }

    /// CN and DNS SAN pb-watch-ops, clientAuth only, not a CA, notBefore now−1 min,
    /// notAfter now+15 min, signed by the intermediate; a fresh key every run.
    #[test]
    fn leaf_is_short_lived_client_only_and_freshly_keyed() {
        let (inter_pem, inter_key) = intermediate();
        let now = 1_796_810_400_000;
        let a = build_leaf(&inter_pem, &inter_key, now).unwrap();
        let b = build_leaf(&inter_pem, &inter_key, now).unwrap();
        assert_eq!(a.chain.len(), 2);
        let (_, leaf) = x509_parser::parse_x509_certificate(a.chain[0].as_ref()).unwrap();
        assert_eq!(leaf.validity().not_before.timestamp() * 1000, now - 60_000);
        assert_eq!(
            leaf.validity().not_after.timestamp() * 1000,
            now + 15 * 60_000
        );
        assert!(leaf.subject().to_string().contains("CN=pb-watch-ops"));
        let san = leaf.subject_alternative_name().unwrap().unwrap();
        assert_eq!(san.value.general_names.len(), 1);
        assert!(format!("{:?}", san.value.general_names[0]).contains("pb-watch-ops.pb.internal"));
        let eku = leaf.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth && !eku.any);
        assert!(!leaf.is_ca());
        // Signed by the intermediate.
        let (_, inter) = x509_parser::parse_x509_certificate(a.chain[1].as_ref()).unwrap();
        leaf.verify_signature(Some(inter.public_key())).unwrap();
        // Never the same key twice.
        assert_ne!(a.key.secret_der(), b.key.secret_der());
    }

    #[test]
    fn ledger_identity_and_server_name_build() {
        let (inter_pem, inter_key) = intermediate();
        let leaf = build_leaf(&inter_pem, &inter_key, 1_796_810_400_000).unwrap();
        // The ledger CA here is the test intermediate (any CA PEM will do for building).
        assert!(tls_config(inter_pem.as_bytes(), "ledger.pb.internal", leaf).is_ok());
        let leaf = build_leaf(&inter_pem, &inter_key, 1_796_810_400_000).unwrap();
        assert!(tls_config(b"not pem", "ledger.pb.internal", leaf).is_err());
    }
}

/// The ledger's paging contract on its real response shapes (pb-ledger service/watch.go).
#[cfg(test)]
mod paging_tests {
    use super::{records_page, stream_page};
    use base64::Engine;
    use serde_json::json;

    fn r(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }
    fn cur(hex: &str) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hex::decode(hex).unwrap())
    }
    fn row(seq: u64, other: bool) -> serde_json::Value {
        if other {
            json!({"seq": seq, "arrival": 5, "other": true})
        } else {
            json!({"seq": seq, "arrival": 5, "event_jcs_b64u": "e30", "tag": "t", "leaf": "l", "epoch": 0, "idx": 0})
        }
    }

    #[test]
    fn records_cursor_is_a_decimal_string_and_must_follow_on() {
        // The real shape: next_cursor "3" (a string) after seqs 1..2.
        let p = json!({"v": 1, "records": [row(1, false), row(2, true)], "settled_below": 9, "next_cursor": "3"});
        let (rows, read, next) = records_page(&p, "s", 1, 4).unwrap();
        assert_eq!((rows.len(), read, next), (1, 2, Some(3)));
        let last = json!({"v": 1, "records": [row(3, false), row(4, false)], "settled_below": 9, "next_cursor": null});
        assert_eq!(records_page(&last, "s", 3, 4).unwrap().2, None);
        // A number where the ledger sends a string is not a cursor.
        let num = json!({"v": 1, "records": [row(1, false)], "settled_below": 9, "next_cursor": 2});
        assert!(records_page(&num, "s", 1, 4).is_err());
        // A cursor that skips, a cursor on an empty page, a gap, a repeat, past latest_seq, and an
        // end short of latest_seq: all refused.
        for bad in [
            json!({"records": [row(1, false)], "next_cursor": "3"}),
            json!({"records": [], "next_cursor": "1"}),
            json!({"records": [row(1, false), row(3, false)], "next_cursor": null}),
            json!({"records": [row(1, false), row(1, false)], "next_cursor": null}),
            json!({"records": [row(1, false), row(2, false), row(3, false), row(4, false), row(5, false)], "next_cursor": null}),
            json!({"records": [row(1, false)], "next_cursor": null}),
        ] {
            assert!(records_page(&bad, "s", 1, 4).is_err(), "{bad}");
        }
    }

    #[test]
    fn stream_cursor_is_the_last_ref_and_refs_strictly_increase() {
        let mut streams = Vec::new();
        let p1 = json!({"v": 1, "streams": [{"stream_ref": r(1), "latest_seq": 3, "latest_arrival": 7}, {"stream_ref": r(2), "latest_seq": 1, "latest_arrival": 7}], "settled_below": 8, "next_cursor": cur(&r(2))});
        assert_eq!(
            stream_page(&p1, &mut streams).unwrap(),
            (8, Some(cur(&r(2))))
        );
        let p2 = json!({"v": 1, "streams": [{"stream_ref": r(3), "latest_seq": 2, "latest_arrival": 7}], "settled_below": 6, "next_cursor": null});
        assert_eq!(stream_page(&p2, &mut streams).unwrap(), (6, None));
        assert_eq!(streams.len(), 3);
        // A ref repeated on the next page (a cycle), a wrong cursor, a cursor on an empty page,
        // an uppercase ref: refused.
        let mut s = streams.clone();
        let again = json!({"streams": [{"stream_ref": r(3), "latest_seq": 2}], "settled_below": 6, "next_cursor": null});
        assert!(stream_page(&again, &mut s).is_err());
        for bad in [
            json!({"streams": [{"stream_ref": r(1), "latest_seq": 1}], "settled_below": 1, "next_cursor": cur(&r(9))}),
            json!({"streams": [], "settled_below": 1, "next_cursor": cur(&r(1))}),
            json!({"streams": [{"stream_ref": r(0xab).to_uppercase(), "latest_seq": 1}], "settled_below": 1, "next_cursor": null}),
        ] {
            assert!(stream_page(&bad, &mut Vec::new()).is_err(), "{bad}");
        }
    }
}

/// Independent re-review: duplicates, the read caps and the ledger's TLS identity.
#[cfg(test)]
mod review_tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn identical_copies_merge_and_a_conflicting_record_is_led1() {
        let v: serde_json::Value =
            serde_json::from_str(pb_formats::vectors::RECORD_KMS_CALL_SIGNED).unwrap();
        let rec: BoxRecord = serde_json::from_str(v["canonical"].as_str().unwrap()).unwrap();
        let mut v: Verified = BTreeMap::new();
        assert!(merge_record(&mut v, "a", rec.clone()).is_none());
        // The same record in a second stream: one record, no alarm.
        assert!(merge_record(&mut v, "b", rec.clone()).is_none());
        assert_eq!(v.len(), 1);
        // A different record for the same (boot, seq): W-LED-1, and the first one stays.
        let mut other = rec.clone();
        other.at += 1;
        let a = merge_record(&mut v, "c", other).unwrap();
        assert_eq!(a.id, AlarmId::Led1);
        assert_eq!(v.len(), 1);
        assert_eq!(v.values().next().unwrap().1, rec);
    }

    #[test]
    fn read_caps_hold_and_latest_seq_cannot_overflow() {
        let page = serde_json::json!({"records": [], "next_cursor": null});
        for latest in [u64::MAX, MAX_RECORDS as u64 + 1] {
            assert!(records_page(&page, "s", 1, latest).is_err(), "{latest}");
        }
        let mut streams: Vec<(String, u64)> =
            (0..MAX_STREAMS).map(|i| (format!("{i:064x}"), 1)).collect();
        let one_more = serde_json::json!({"streams": [{"stream_ref": "f".repeat(64), "latest_seq": 1}], "settled_below": 1, "next_cursor": null});
        assert!(stream_page(&one_more, &mut streams).is_err());
    }

    fn ca(name: &str) -> (rcgen::Issuer<'static, rcgen::KeyPair>, String) {
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        let pem = p.clone().self_signed(&k).unwrap().pem();
        (rcgen::Issuer::new(p, k), pem)
    }

    fn server(
        issuer: &rcgen::Issuer<'static, rcgen::KeyPair>,
        name: &str,
    ) -> rustls_pki_types::CertificateDer<'static> {
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let p = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        p.signed_by(&k, issuer).unwrap().der().clone()
    }

    /// The ledger is verified against the packaged CA under its fixed name, whatever SNI the URL
    /// carries: a certificate for another name, or from another CA, is refused.
    #[test]
    fn ledger_server_cert_must_be_from_the_ca_and_for_the_fixed_name() {
        use rustls::client::danger::ServerCertVerifier;
        let (ca1, ca1_pem) = ca("ledger ca");
        let (ca2, _) = ca("other ca");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_pki_types::pem::PemObject::pem_slice_iter(ca1_pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let inner =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap();
        let v = AsName {
            inner,
            name: rustls_pki_types::ServerName::try_from("ledger.pb.internal").unwrap(),
        };
        let sni = rustls_pki_types::ServerName::try_from("watch.ledger.pb.internal").unwrap();
        let now = rustls_pki_types::UnixTime::now();
        let ok = server(&ca1, "ledger.pb.internal");
        assert!(v.verify_server_cert(&ok, &[], &sni, &[], now).is_ok());
        let wrong_name = server(&ca1, "watch.ledger.pb.internal");
        assert!(v
            .verify_server_cert(&wrong_name, &[], &sni, &[], now)
            .is_err());
        let other_ca = server(&ca2, "ledger.pb.internal");
        assert!(v
            .verify_server_cert(&other_ca, &[], &sni, &[], now)
            .is_err());
    }
}

/// Re-review: a fake ledger through `read_ledger` (no TLS, no KMS).
#[cfg(test)]
mod ledger_tests {
    use super::*;
    use base64::Engine;
    use pb_formats::common::{B64u, Hash32};
    use serde_json::json;

    fn vector_record() -> BoxRecord {
        let v: serde_json::Value =
            serde_json::from_str(pb_formats::vectors::RECORD_KMS_CALL_SIGNED).unwrap();
        serde_json::from_str(v["canonical"].as_str().unwrap()).unwrap()
    }

    fn log_with(pcrs: &[&str]) -> LogReport {
        LogReport {
            log_id: Hash32::of(b"log"),
            head_seq: 1,
            head_hash: Hash32::of(b"h"),
            keys_read: 1,
            key_set_version: 1,
            activations: pcrs
                .iter()
                .enumerate()
                .map(|(i, p)| pb_releaselog::Activation {
                    seq: 2 + i as u64,
                    release_seq: 1,
                    pcr0: p.to_string(),
                    pcrs: pb_formats::releaselog::Pcrs {
                        pcr0: p.to_string(),
                        pcr1: "00".repeat(48),
                        pcr2: "00".repeat(48),
                    },
                    fast_lane: false,
                    stored_at: 0,
                })
                .collect(),
            switched_off: vec![],
            alarms_total: 0,
            alarms: vec![],
            equivocations_total: 0,
            first_equivocation: None,
            single_signer_forks: Default::default(),
            signed_refused_first: 0,
            enrolled_servers: Default::default(),
            break_glass: vec![],
            break_glass_total: 0,
            integrations: Default::default(),
            stray_keys: vec![],
            beyond_end: vec![],
            fresh: true,
            releases: Default::default(),
            dev_passed: vec![],
            dev_runner_since: None,
            last_off_all: None,
            last_off_box_version: Default::default(),
            box_versions_off: Default::default(),
            // Activated at 0 and still live, as an activation entry opens a period.
            box_version_periods: pcrs
                .iter()
                .map(|p| (p.to_string(), vec![(0, None)]))
                .collect(),
        }
    }

    /// The box-config pin follows the newest live activation's release; an activation whose
    /// version is switched off doesn't count; no live activation or an unpinned release refuses.
    #[test]
    fn box_config_pin_is_the_live_releases() {
        use crate::watch::box_config_for_live;
        const PINS: &[(&str, &str)] = &[("aa", "c13"), ("bb", "c17")];
        let mut rep = log_with(&["aa", "bb"]);
        rep.activations[0].release_seq = 13;
        rep.activations[1].release_seq = 17;
        rep.box_version_periods = [
            ("aa".to_string(), vec![(1, Some(9))]),
            ("bb".to_string(), vec![(5, None)]),
        ]
        .into();
        assert_eq!(box_config_for_live(&rep, PINS).unwrap().0, "c17");
        // 13 live, 17 switched off: release 13's pin.
        rep.box_version_periods = [
            ("aa".to_string(), vec![(1, None)]),
            ("bb".to_string(), vec![(5, Some(9))]),
        ]
        .into();
        assert_eq!(box_config_for_live(&rep, PINS).unwrap().0, "c13");
        // Both live: the newest activation.
        rep.box_version_periods = [
            ("aa".to_string(), vec![(1, None)]),
            ("bb".to_string(), vec![(5, None)]),
        ]
        .into();
        assert_eq!(box_config_for_live(&rep, PINS).unwrap().0, "c17");
        // A live box version with no pin, or nothing live: refuse. The release seq is not the key.
        rep.activations[1].pcr0 = "cc".into();
        rep.box_version_periods = [
            ("aa".to_string(), vec![(1, Some(9))]),
            ("cc".to_string(), vec![(5, None)]),
        ]
        .into();
        let e = box_config_for_live(&rep, PINS).unwrap_err();
        assert!(
            e.contains("no box-config pin for the live box version cc"),
            "{e}"
        );
        rep.box_version_periods = Default::default();
        assert!(box_config_for_live(&rep, PINS).is_err());
    }

    /// a live release's own `box_config_sha256` in the signed log
    /// wins over the pin table, and binds even a PCR0 the table never heard of; an earlier
    /// release (None) still falls back to the table.
    #[test]
    fn box_config_from_the_signed_release_wins_over_the_pin_table() {
        use crate::watch::box_config_for_live;
        const PINS: &[(&str, &str)] = &[("aa", "c13")];
        let seen = |bc: Option<Hash32>| pb_releaselog::ReleaseSeen {
            source_sha256: Hash32::of(b"s"),
            images: vec![],
            pcr0: Some("aa".into()),
            box_config_sha256: bc,
            box_main: None,
        };
        let mut rep = log_with(&["aa"]);
        rep.activations[0].release_seq = 13;
        rep.releases.insert(13, seen(Some(Hash32::of(b"cfg"))));
        assert_eq!(
            box_config_for_live(&rep, PINS).unwrap(),
            (Hash32::of(b"cfg").0, true),
            "a release that signs box_config_sha256 names it"
        );
        rep.releases.insert(13, seen(None));
        assert_eq!(
            box_config_for_live(&rep, PINS).unwrap(),
            ("c13".to_string(), false),
            "an earlier release: the pin table"
        );
        // An unpinned PCR0 is bound by its signed release alone.
        let mut rep = log_with(&["dd"]);
        rep.activations[0].release_seq = 14;
        rep.releases.insert(14, seen(Some(Hash32::of(b"cfg14"))));
        assert_eq!(
            box_config_for_live(&rep, PINS).unwrap().0,
            Hash32::of(b"cfg14").0
        );
        rep.releases.insert(14, seen(None));
        assert!(box_config_for_live(&rep, PINS).is_err());
    }

    /// The shipped pins (signed log entries 21/23 and the next build's manifest): release 21
    /// live → 8ad48d00…; after the switch to the next release (any seq) → 8ad48d00…; a log entry
    /// whose activation names an unpinned PCR0 refuses. Every pin is 96-hex PCR0 → 64-hex SHA-256.
    #[test]
    fn shipped_dev_pins_cover_release_21_dev7_dev8_and_refuse_an_unpinned_pcr0() {
        use crate::watch::{box_config_for_live, box_config_pins};
        let pins = box_config_pins(caphub_verify::publog::Log::Dev);
        let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
        assert!(
            pins.iter().all(|(p, h)| hex(p, 96) && hex(h, 64)),
            "{pins:?}"
        );
        const R21: &str = "e26574a3ac915286507d2646fe4a31e63c7d78e89a2e7ead0ecdabc75864270121b5716406b1c9f659986e5dced0e898";
        const DEV7: &str = "f761cde4a3a81839b64c91d18774f4d63427798212c878ae5c889a615c3e4f65eb70f458191cec454454089997bc9260";
        const BC: &str = "8ad48d0059c8561bf72648f51d1eda336985f2bcf3ab8fd6b99702613346a276";
        let mut rep = log_with(&[R21]);
        rep.activations[0].release_seq = 21;
        rep.box_version_periods = [(R21.to_string(), vec![(23, None)])].into();
        assert_eq!(box_config_for_live(&rep, pins).unwrap().0, BC);
        // The switch: the next release activated (its seq unknown here), release 21 switched off.
        let mut rep = log_with(&[R21, DEV7]);
        rep.activations[0].release_seq = 21;
        rep.activations[1].release_seq = 99;
        rep.box_version_periods = [
            (R21.to_string(), vec![(23, Some(100))]),
            (DEV7.to_string(), vec![(100, None)]),
        ]
        .into();
        assert_eq!(box_config_for_live(&rep, pins).unwrap().0, BC);
        // The following switch: the next release activated, the previous one switched off.
        const DEV8: &str = "140db43a670095bd9237568e96adac37cc535dd4031c3b0abd7369b9122d87424b8722c8d82e474be6995a6adfc9a0c5";
        let mut rep8 = log_with(&[R21, DEV7, DEV8]);
        rep8.activations[0].release_seq = 21;
        rep8.activations[1].release_seq = 99;
        rep8.activations[2].release_seq = 120;
        rep8.box_version_periods = [
            (R21.to_string(), vec![(23, Some(100))]),
            (DEV7.to_string(), vec![(100, Some(121))]),
            (DEV8.to_string(), vec![(121, None)]),
        ]
        .into();
        assert_eq!(box_config_for_live(&rep8, pins).unwrap().0, BC);
        // Next: the box-config changed (bec5574, ledger.log_id), so the live pin changes.
        const DEV9: &str = "b946d24c7213e2b3df5d9abe5f6d4841ef99ba8fa89d4db805b5fedf21340f0dea60540089ecbdb0ebd125b2a8cd527f";
        let mut rep9 = log_with(&[R21, DEV7, DEV8, DEV9]);
        for (a, s) in rep9.activations.iter_mut().zip([21, 99, 120, 140]) {
            a.release_seq = s;
        }
        rep9.box_version_periods = [
            (R21.to_string(), vec![(23, Some(100))]),
            (DEV7.to_string(), vec![(100, Some(121))]),
            (DEV8.to_string(), vec![(121, Some(141))]),
            (DEV9.to_string(), vec![(141, None)]),
        ]
        .into();
        assert_eq!(
            box_config_for_live(&rep9, pins).unwrap().0,
            "90b77ce1268597ed73434e55a4df64d774daf24873f6badd68f76a138dff45dd"
        );
        // Next, same box-config: the new activation selects its own pin.
        const DEV10: &str = "f72b28b7180a2a2b3680e6790d1625232c74a99972e1f70d034a00bf31407adcbbac29cb726c78caec981a4b03bb914a";
        let mut rep10 = log_with(&[DEV9, DEV10]);
        rep10.activations[0].release_seq = 140;
        rep10.activations[1].release_seq = 160;
        rep10.box_version_periods = [
            (DEV9.to_string(), vec![(141, Some(161))]),
            (DEV10.to_string(), vec![(161, None)]),
        ]
        .into();
        assert_eq!(
            box_config_for_live(&rep10, pins).unwrap().0,
            "90b77ce1268597ed73434e55a4df64d774daf24873f6badd68f76a138dff45dd"
        );
        assert!(pins.iter().any(|(p, _)| *p == DEV10));
        // Next (box-config changed in ca98610): the new activation selects 00a8ec61.
        const DEV11: &str = "eb1e6ecb742aae81d347f1a6b8d192f45ebc1a1d54b75f01620715bd33e862a310913dbe6f0d5a61aaf25ebed8adc110";
        let mut rep11 = log_with(&[DEV10, DEV11]);
        rep11.activations[0].release_seq = 160;
        rep11.activations[1].release_seq = 180;
        rep11.box_version_periods = [
            (DEV10.to_string(), vec![(161, Some(181))]),
            (DEV11.to_string(), vec![(181, None)]),
        ]
        .into();
        assert_eq!(
            box_config_for_live(&rep11, pins).unwrap().0,
            "00a8ec61912f0a1107362ddb8124ad3a40497eb60c514b2cef491e1fce3e7975"
        );
        // A release skipped, box-config changed again: 88c685c2.
        const DEV12: &str = "8dcd5bccbca6c680b73aff2a99cb4980863c995362c28614a3644caf9d7fd0de0a73ec076508a97fc9859ce1fe97748a";
        let mut rep12 = log_with(&[DEV10, DEV12]);
        rep12.activations[0].release_seq = 160;
        rep12.activations[1].release_seq = 200;
        rep12.box_version_periods = [
            (DEV10.to_string(), vec![(161, Some(201))]),
            (DEV12.to_string(), vec![(201, None)]),
        ]
        .into();
        assert_eq!(
            box_config_for_live(&rep12, pins).unwrap().0,
            "88c685c28e77d9ad3fcdee8b123224623cde7e0d813abb055431a43de31dcd8f"
        );
        // An activation of an unpinned PCR0 refuses (never falls back to another release's pin).
        let other = "ab".repeat(48);
        rep.activations[1].pcr0 = other.clone();
        rep.box_version_periods = [
            (R21.to_string(), vec![(23, Some(100))]),
            (other, vec![(100, None)]),
        ]
        .into();
        assert!(box_config_for_live(&rep, pins).is_err());
        assert!(box_config_pins(caphub_verify::publog::Log::Prod).is_empty());
    }

    fn pin(pcr0: &str) -> PinnedRecordKey {
        PinnedRecordKey {
            pcr0: pcr0.into(),
            record_key_id: Hash32::of(b"k"),
            record_public_key: B64u::encode(b"k"),
            attestation_sha256: Hash32::of(b"a"),
            pinned_at: 0,
        }
    }

    fn row(seq: u64, rec: &BoxRecord) -> serde_json::Value {
        let ev =
            serde_json::to_vec(&json!({"type": "box.record", "payload": {"record": rec}})).unwrap();
        json!({"seq": seq, "arrival": 1, "event_jcs_b64u":
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ev)})
    }

    fn sref(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    /// (4)+(5a): stream A carries a record of a never-activated version (W-LED-9), then stream B
    /// fails: the W-LED-9 found first is kept alongside the error.
    #[test]
    fn an_alarm_found_before_a_ledger_error_is_kept() {
        let mut forged = vector_record();
        forged.box_pcr0 = "ee".repeat(48);
        let (a, b) = (sref(0xaa), sref(0xbb));
        let mut fetch = |p: &str| -> Result<serde_json::Value, String> {
            if p == "/v1/watch/streams" {
                Ok(
                    json!({"v": 1, "streams": [{"stream_ref": a, "latest_seq": 1}, {"stream_ref": b, "latest_seq": 1}], "settled_below": 9, "next_cursor": null}),
                )
            } else if p.starts_with(&format!("/v1/watch/streams/{a}/")) {
                Ok(
                    json!({"v": 1, "records": [row(1, &forged)], "settled_below": 9, "next_cursor": null}),
                )
            } else {
                Err("ledger: HTTP 500".into())
            }
        };
        let mut alarms = Vec::new();
        let r = read_ledger(
            &mut fetch,
            &[pin(&"11".repeat(48))],
            &log_with(&[&"11".repeat(48)]),
            &mut alarms,
        );
        assert!(r.is_err());
        assert!(
            alarms
                .iter()
                .any(|x| x.id == AlarmId::Led9 && x.detail.contains("never activated")),
            "{alarms:?}"
        );
    }

    /// (5b): a record of an OLD activated version that has no pin cannot be checked: it is counted
    /// as unverified (the run then exits 2), never silently passed.
    #[test]
    fn an_unpinned_old_version_record_is_unverified_not_passed() {
        let old = vector_record();
        let s = sref(0xaa);
        let rec = old.clone();
        let mut fetch = |p: &str| -> Result<serde_json::Value, String> {
            if p == "/v1/watch/streams" {
                Ok(
                    json!({"v": 1, "streams": [{"stream_ref": s, "latest_seq": 1}], "settled_below": 9, "next_cursor": null}),
                )
            } else {
                Ok(
                    json!({"v": 1, "records": [row(1, &rec)], "settled_below": 9, "next_cursor": null}),
                )
            }
        };
        let live = "11".repeat(48);
        let mut alarms = Vec::new();
        let read = read_ledger(
            &mut fetch,
            &[pin(&live)],
            &log_with(&[&old.box_pcr0, &live]),
            &mut alarms,
        )
        .unwrap();
        assert_eq!(read.unpinned.get(&old.box_pcr0), Some(&1));
        assert!(read.verified.is_empty());
    }

    /// The 84 W-KMS-1 "no box record" (staging, 2026-12-10): after a switch, a record of the
    /// switched-off version verifies once its historic pin (watch-config `record_signers`) is
    /// added next to the live one; without it the same record stays unverified, never passed.
    #[test]
    fn a_switched_off_versions_record_verifies_with_its_historic_pin() {
        use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
        let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let pk = k.public_key().as_ref().to_vec();
        let (old, live) = ("e2".repeat(48), "f7".repeat(48));
        let historic = PinnedRecordKey {
            pcr0: old.clone(),
            record_key_id: Hash32::of(&pk),
            record_public_key: B64u::encode(&pk),
            attestation_sha256: Hash32::of(b"a"),
            pinned_at: 0,
        };
        let mut r = vector_record();
        r.box_pcr0 = old.clone();
        r.record_key_id = Hash32::of(&pk);
        let mut sig = vec![0u8; 3309];
        let n = k.sign(&r.signing_bytes().unwrap(), &mut sig).unwrap();
        r.sig = B64u::encode(&sig[..n]);
        let s = sref(0xaa);
        // `old` switched off at `off` (its only period closed), `live` open.
        let rep_off = |off: i64| {
            let mut rep = log_with(&[&old, &live]);
            rep.box_version_periods
                .insert(old.clone(), vec![(0, Some(off))]);
            rep
        };
        let read_with = |pins: &[PinnedRecordKey], rep: &LogReport| {
            let rec = r.clone();
            let mut fetch = |p: &str| -> Result<serde_json::Value, String> {
                if p == "/v1/watch/streams" {
                    Ok(
                        json!({"v": 1, "streams": [{"stream_ref": s, "latest_seq": 1}], "settled_below": 9, "next_cursor": null}),
                    )
                } else {
                    Ok(
                        json!({"v": 1, "records": [row(1, &rec)], "settled_below": 9, "next_cursor": null}),
                    )
                }
            };
            let mut alarms = Vec::new();
            let read = read_ledger(&mut fetch, pins, rep, &mut alarms).unwrap();
            (read, alarms)
        };
        // Dated before the switch-off: verifies with the historic pin.
        let before = rep_off(r.at + 1);
        let (read, alarms) = read_with(&[pin(&live), historic.clone()], &before);
        assert_eq!(read.verified.len(), 1);
        assert!(read.unpinned.is_empty() && alarms.is_empty(), "{alarms:?}");
        // Without the historic pin: unverified, never passed.
        let (read, _) = read_with(&[pin(&live)], &before);
        assert!(read.verified.is_empty());
        assert_eq!(read.unpinned.get(&old), Some(&1));
        // Dated at or after the switch-off (security review): W-LED-9, dropped, not verified.
        for off in [r.at, r.at - 1] {
            let (read, alarms) = read_with(&[pin(&live), historic.clone()], &rep_off(off));
            assert!(read.verified.is_empty());
            assert_eq!(alarms.len(), 1, "{alarms:?}");
            assert_eq!(alarms[0].id, AlarmId::Led9);
            assert!(alarms[0].detail.contains("outside its activation periods"));
        }
    }

    /// pb-ledger's read-only export of the staging ledger's pins (2026-12-10T17:41:15Z, sha256
    /// a5ea5908…): both RecordSigners verify against the AWS Nitro root at their own timestamps,
    /// giving release 21's (e26574a3…) and the next release's (f761cde4…) record keys. Unactivated, refused.
    #[test]
    fn the_staging_ledger_signers_verify_against_the_aws_nitro_root() {
        let signers: Vec<pb_formats::api::RecordSigner> = serde_json::from_str(include_str!(
            "../tests/vectors/record-signers.staging-20261210T174115Z.json"
        ))
        .unwrap();
        const E2: &str = "e26574a3ac915286507d2646fe4a31e63c7d78e89a2e7ead0ecdabc75864270121b5716406b1c9f659986e5dced0e898";
        const F7: &str = "f761cde4a3a81839b64c91d18774f4d63427798212c878ae5c889a615c3e4f65eb70f458191cec454454089997bc9260";
        let roots = vec![caphub_verify::attestation::aws_nitro_root_der().unwrap()];
        let pins = historic_pins(&signers, &roots, &log_with(&[E2, F7])).unwrap();
        let got: Vec<(&str, &str)> = pins
            .iter()
            .map(|p| (p.pcr0.as_str(), p.record_key_id.0.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    E2,
                    "9f41aea73e2eb5b3371c115a03fed088a23e18afe199d120a6270d12399de988"
                ),
                (
                    F7,
                    "55a9ff8d3c735f9b1fdcc5a7b5f9fb485fdf1ff3f3bf5bfe22dc184fb90f9c48"
                )
            ]
        );
        assert_eq!(
            (
                pins[0].attestation_sha256.0.as_str(),
                pins[1].attestation_sha256.0.as_str()
            ),
            (
                "69a2cbc9ce891173601dc0c35b46de248431100499fed8b85a47ca96a752349c",
                "892039df57b05f835037a758b4829a81417e0c11e3f5d9d3fba24aac1059cebb"
            )
        );
        // Only e26574a3 activated: f761cde4's signer refuses the whole set (exit 2).
        assert!(historic_pins(&signers, &roots, &log_with(&[E2])).is_err());
    }

    /// Security review: a closed period's CreateKey record adds its key only when CloudTrail
    /// shows the BOX role made that call, under the record's own request id, inside the period.
    #[test]
    fn a_closed_periods_create_key_needs_the_box_s_own_create_event() {
        use caphub_watch::kms_match::Config;
        const BOX: &str = "arn:aws:iam::111122223333:role/pb-box";
        const ADMIN: &str = "arn:aws:iam::111122223333:role/pb-admin";
        const ARN: &str = "arn:aws:kms:eu-west-1:111122223333:key/k1";
        let cfg = Config {
            box_role_arns: vec![BOX.into()],
            key_admin_role_arns: vec![ADMIN.into()],
            ..Config::default()
        };
        let ev = |who: &str, rid: &str, t: i64, err: Option<&str>| TrailEvent {
            event_id: "e1".into(),
            event_time_ms: t,
            event_source: "kms.amazonaws.com".into(),
            event_name: "CreateKey".into(),
            request_id: Some(rid.into()),
            user_agent: None,
            principal_arn: Some(format!(
                "arn:aws:sts::111122223333:assumed-role/{}/s",
                who.rsplit('/').next().unwrap()
            )),
            access_key_id: None,
            account_id: Some("111122223333".into()),
            key_arn: None,
            key_refs: vec![],
            encryption_context: BTreeMap::new(),
            error_code: err.map(Into::into),
            created_key_arn: Some(ARN.into()),
            created_policy_jcs_sha256: None,
            policy_pcr0s: None,
            alias_name: None,
            alias_target: None,
            assumed_role_arn: None,
            recipient_attested: false,
            s3_bucket: None,
            s3_key: None,
            s3_prefix: None,
        };
        let w = Some((100, Some(200)));
        let run = |e: TrailEvent| {
            let mut cat = KeyCatalog::default();
            let cc = vec![(ARN.to_string(), "kr1".to_string(), w, "rid-1".to_string())];
            catalog_closed_creates(&cfg, &[e], cc, &mut cat);
            cat.class(ARN).is_some()
        };
        assert!(run(ev(BOX, "rid-1", 150, None)), "the box's own event");
        assert!(!run(ev(ADMIN, "rid-1", 150, None)), "another principal");
        assert!(!run(ev(BOX, "rid-2", 150, None)), "another request id");
        assert!(!run(ev(BOX, "rid-1", 200, None)), "after the period");
        assert!(!run(ev(BOX, "rid-1", 99, None)), "before the period");
        assert!(
            !run(ev(BOX, "rid-1", 150, Some("AccessDenied"))),
            "failed call"
        );
        // An empty request id confirms nothing; an already-catalogued key keeps its class.
        let mut cat = KeyCatalog::default();
        let cc = vec![(ARN.to_string(), "kr1".to_string(), w, String::new())];
        catalog_closed_creates(&cfg, &[ev(BOX, "", 150, None)], cc, &mut cat);
        assert!(cat.class(ARN).is_none(), "empty request id");
        cat.keys.insert(ARN.into(), KeyClass::Passphrase);
        let cc = vec![(ARN.to_string(), "kr1".to_string(), w, "rid-1".to_string())];
        catalog_closed_creates(&cfg, &[ev(BOX, "rid-1", 150, None)], cc, &mut cat);
        assert!(matches!(cat.class(ARN), Some(KeyClass::Passphrase)));
    }

    /// (+ amendment 75e2345): a call by the switched-off box, attributed by request
    /// id to its dropped record, between its off_switch and the earlier of the successor's first
    /// verified record and the narrowing PutKeyPolicy, is an Alarm, not a HALT. Anything else HALTs.
    #[test]
    fn switch_edge_calls_follow_formats_71_154() {
        use caphub_watch::kms_match::{check, Clocks, Config};
        const ACCT: &str = "111122223333";
        const BOX: &str = "arn:aws:iam::111122223333:role/pb-box";
        const ADMIN: &str = "arn:aws:iam::111122223333:role/pb-key-admin";
        let (p, q) = ("aa".repeat(48), "bb".repeat(48));
        let mut rep = log_with(&[&p, &q]);
        // P switched off at 100 s; its successor Q activated at 110 s.
        rep.box_version_periods = [
            (p.clone(), vec![(0, Some(100_000))]),
            (q.clone(), vec![(110_000, None)]),
        ]
        .into();
        let rec = |rid: &str, at: i64| KmsCallRec {
            stream: "box".into(),
            boot_id: "b0".into(),
            seq: 7,
            at_ms: at,
            op: "GenerateMac".into(),
            key_ref: None,
            aws_request_id: rid.into(),
            client_nonce: String::new(),
            order_request_id: None,
            statement_hash: None,
            kms_key_arn: None,
            valid_from_ms: None,
            valid_until_ms: None,
        };
        let ev = |id: &str, name: &str, who: &str, t: i64, pcr0s: Option<Vec<String>>| TrailEvent {
            event_id: id.into(),
            event_time_ms: t,
            event_source: "kms.amazonaws.com".into(),
            event_name: name.into(),
            request_id: Some("r1".into()),
            user_agent: None,
            principal_arn: Some(format!(
                "arn:aws:sts::{ACCT}:assumed-role/{}/s",
                who.rsplit('/').next().unwrap()
            )),
            access_key_id: None,
            account_id: Some(ACCT.into()),
            key_arn: None,
            key_refs: vec![],
            encryption_context: BTreeMap::new(),
            error_code: None,
            created_key_arn: None,
            created_policy_jcs_sha256: None,
            policy_pcr0s: pcr0s,
            alias_name: None,
            alias_target: None,
            assumed_role_arn: None,
            recipient_attested: false,
            s3_bucket: None,
            s3_key: None,
            s3_prefix: None,
        };
        let call = ev("e1", "GenerateMac", BOX, 120_000, None);
        // (halts, alarms) of one run.
        let run = |rep: &LogReport,
                   dropped: &[KmsCallRec],
                   live: &[(String, i64)],
                   evs: &[TrailEvent]| {
            let d: Vec<_> = dropped.iter().map(|r| (p.clone(), r.clone())).collect();
            let cfg = Config {
                box_accounts: vec![ACCT.into()],
                box_role_arns: vec![BOX.into()],
                key_admin_role_arns: vec![ADMIN.into()],
                switch_edges: switch_edges(rep, live, &d, evs),
                ..Config::default()
            };
            let t = 10_000_000;
            let clocks = Clocks {
                now_ms: t,
                ledger_head_at_ms: t,
                trail_complete_until_ms: t,
            };
            let r = check(&cfg, &KeyCatalog::default(), evs, &[], &[], clocks);
            (
                // As the exit code counts it (an Alarm-class id with no scope is not a HALT).
                r.alarms.iter().filter(|a| crate::watch::is_halt(a)).count(),
                r.alarms.len(),
            )
        };
        // Between the off_switch and the successor's first record (125 s): an Alarm, not a HALT.
        let one = [call.clone()];
        let took = [(q.clone(), 125_000)];
        assert_eq!(run(&rep, &[rec("r1", 119_000)], &took, &one), (0, 1));
        // After the successor's first verified record (115 s): HALT.
        let live = [(q.clone(), 115_000)];
        assert_eq!(run(&rep, &[rec("r1", 119_000)], &live, &one), (1, 1));
        // A record of another version from before the close does not end the window.
        let early = [(q.clone(), 90_000), (q.clone(), 125_000)];
        assert_eq!(run(&rep, &[rec("r1", 119_000)], &early, &one), (0, 1));
        // Nothing has taken over yet (no other version's record from the close on), including a
        // successor that is unpinned or has not recorded: HALT (security review).
        assert_eq!(run(&rep, &[rec("r1", 119_000)], &[], &one), (1, 1));
        let mut alone = rep.clone();
        alone.box_version_periods.remove(&q);
        assert_eq!(run(&alone, &[rec("r1", 119_000)], &[], &one), (1, 1));
        // After a PutKeyPolicy that removes P (still accepts Q): HALT. One that keeps P doesn't.
        // A removal before the off_switch (but in P's closed period) leaves no window.
        for (t, pcrs, halts) in [
            (118_000, vec![q.clone()], 1),
            (118_000, vec![p.clone(), q.clone()], 0),
            (50_000, vec![q.clone()], 1),
        ] {
            let pkp = ev("e2", "PutKeyPolicy", ADMIN, t, Some(pcrs));
            assert_eq!(
                run(&rep, &[rec("r1", 119_000)], &took, &[call.clone(), pkp]),
                (halts, 1),
                "PutKeyPolicy at {t}"
            );
        }
        // P re-activated at 118 s (security review: its `at` must not reach past that): HALT.
        let mut again = rep.clone();
        again.box_version_periods.insert(
            p.clone(),
            vec![(0, Some(100_000)), (118_000, Some(130_000))],
        );
        assert_eq!(run(&again, &[rec("r1", 117_000)], &took, &one), (1, 1));
        // A lost answer (no request id), or a record for another request: HALT.
        assert_eq!(run(&rep, &[rec("", 119_000)], &took, &one), (1, 1));
        assert_eq!(run(&rep, &[rec("r2", 119_000)], &took, &one), (1, 1));
        // A record for another op: HALT.
        let mut sign = rec("r1", 119_000);
        sign.op = "Sign".into();
        assert_eq!(run(&rep, &[sign], &took, &one), (1, 1));
        // The call's own CloudTrail time before the off_switch is not the edge: HALT.
        let before = [ev("e1", "GenerateMac", BOX, 99_000, None)];
        assert_eq!(run(&rep, &[rec("r1", 119_000)], &took, &before), (1, 1));
        // Not settled yet (the successor's first record may still be on its way): pending.
        let d = [(p.clone(), rec("r1", 119_000))];
        let cfg = Config {
            box_accounts: vec![ACCT.into()],
            box_role_arns: vec![BOX.into()],
            switch_edges: switch_edges(&rep, &took, &d, &one),
            ..Config::default()
        };
        let early = Clocks {
            now_ms: 125_000,
            ledger_head_at_ms: 125_000,
            trail_complete_until_ms: 125_000,
        };
        let r = check(&cfg, &KeyCatalog::default(), &one, &[], &[], early);
        assert!(r.alarms.is_empty() && r.pending == ["e1"], "{r:?}");
        // One record explains one call only.
        let twice = [call.clone(), ev("e3", "GenerateMac", BOX, 121_000, None)];
        assert_eq!(run(&rep, &[rec("r1", 119_000)], &took, &twice), (1, 2));
    }

    /// validity: None for a never-switched-off live version; else the containing period (open or
    /// closed); an empty window outside every period or with no periods (fail closed).
    #[test]
    fn validity_is_the_containing_period() {
        const EMPTY: Option<(i64, Option<i64>)> = Some((i64::MAX, Some(i64::MIN)));
        let (p, q) = ("aa".repeat(48), "bb".repeat(48));
        let mut rep = log_with(&[&p, &q]);
        assert_eq!(validity(&rep, &p, 5), None);
        rep.box_version_periods
            .insert(p.clone(), vec![(0, Some(10)), (20, Some(30))]);
        assert_eq!(validity(&rep, &p, 5), Some((0, Some(10))));
        assert_eq!(validity(&rep, &p, 25), Some((20, Some(30))));
        assert_eq!(validity(&rep, &p, 15), EMPTY);
        assert_eq!(validity(&rep, &p, 30), EMPTY);
        // Off and back on: the open period bounds from below; the gap explains nothing.
        rep.box_version_periods
            .insert(p.clone(), vec![(0, Some(10)), (20, None)]);
        assert_eq!(validity(&rep, &p, 25), Some((20, None)));
        assert_eq!(validity(&rep, &p, 15), EMPTY);
        assert!(
            in_validity(validity(&rep, &p, 25), 99) && !in_validity(validity(&rep, &p, 25), 15)
        );
        assert!(!in_validity(EMPTY, 0) && in_validity(None, i64::MIN));
        rep.box_version_periods.remove(&q);
        assert_eq!(validity(&rep, &q, 5), EMPTY);
    }

    /// A boot runs one box version: two of its records naming different PCR0s is W-LED-9.
    #[test]
    fn one_boot_naming_two_versions_is_led9() {
        let a = vector_record();
        let mut b = a.clone();
        b.seq += 1;
        b.box_pcr0 = "22".repeat(48);
        let s = sref(0xaa);
        let mut fetch = |p: &str| -> Result<serde_json::Value, String> {
            if p == "/v1/watch/streams" {
                Ok(
                    json!({"v": 1, "streams": [{"stream_ref": s, "latest_seq": 2}], "settled_below": 9, "next_cursor": null}),
                )
            } else {
                Ok(
                    json!({"v": 1, "records": [row(1, &a), row(2, &b)], "settled_below": 9, "next_cursor": null}),
                )
            }
        };
        let mut alarms = Vec::new();
        read_ledger(
            &mut fetch,
            &[],
            &log_with(&[&a.box_pcr0, &b.box_pcr0]),
            &mut alarms,
        )
        .unwrap();
        assert!(
            alarms
                .iter()
                .any(|x| x.id == AlarmId::Led9 && x.detail.contains("box versions")),
            "{alarms:?}"
        );
    }

    /// ci-repro's proof of W-LED-1: one boot's records, signed
    /// with a real ML-DSA-65 record key and pinned, spread over two streams. All present: no
    /// alarm. The ledger withholds seq 3 from the watcher's read: W-LED-1 "box seq gap: 2 then 4".
    /// Run: scripts/cargo.sh test -p caphub --bin caphub withheld_record
    #[test]
    fn a_withheld_record_is_a_led1_seq_gap() {
        use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
        let k = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let pk = k.public_key().as_ref().to_vec();
        let pcr0 = "11".repeat(48);
        let key = PinnedRecordKey {
            pcr0: pcr0.clone(),
            record_key_id: Hash32::of(&pk),
            record_public_key: B64u::encode(&pk),
            attestation_sha256: Hash32::of(b"a"),
            pinned_at: 0,
        };
        let signed = |seq: u64| {
            let mut r = vector_record();
            r.seq = seq;
            r.box_pcr0 = pcr0.clone();
            r.record_key_id = Hash32::of(&pk);
            let mut sig = vec![0u8; 3309];
            let n = k.sign(&r.signing_bytes().unwrap(), &mut sig).unwrap();
            r.sig = B64u::encode(&sig[..n]);
            r
        };
        let recs: Vec<BoxRecord> = (1..=4).map(signed).collect();
        // The signatures are really checked: the pinned key verifies them, a flipped byte fails.
        let pins = std::slice::from_ref(&key);
        assert!(caphub_verify::boxfile::verify_box_record(&recs[1], pins).is_ok());
        let mut bad = recs[1].clone();
        let mut sig = bad.sig.decode().unwrap();
        sig[0] ^= 1;
        bad.sig = B64u::encode(&sig);
        assert!(caphub_verify::boxfile::verify_box_record(&bad, pins).is_err());
        let (a, b) = (sref(0xaa), sref(0xbb));
        let run = |withhold: Option<u64>| {
            // Stream a carries seqs 1 and 3, stream b seqs 2 and 4 (one box counter per boot).
            let page = |want: u64| -> Vec<serde_json::Value> {
                recs.iter()
                    .filter(|r| r.seq % 2 == want && Some(r.seq) != withhold)
                    .enumerate()
                    .map(|(i, r)| row(i as u64 + 1, r))
                    .collect()
            };
            let (pa, pb) = (page(1), page(0));
            let (la, lb) = (pa.len(), pb.len());
            let mut fetch = |p: &str| -> Result<serde_json::Value, String> {
                if p == "/v1/watch/streams" {
                    Ok(
                        json!({"v": 1, "streams": [{"stream_ref": a, "latest_seq": la},
                        {"stream_ref": b, "latest_seq": lb}], "settled_below": 9, "next_cursor": null}),
                    )
                } else if p.starts_with(&format!("/v1/watch/streams/{a}/")) {
                    Ok(json!({"v": 1, "records": pa, "settled_below": 9, "next_cursor": null}))
                } else {
                    Ok(json!({"v": 1, "records": pb, "settled_below": 9, "next_cursor": null}))
                }
            };
            let mut alarms = Vec::new();
            let read = read_ledger(
                &mut fetch,
                std::slice::from_ref(&key),
                &log_with(&[&pcr0]),
                &mut alarms,
            )
            .unwrap();
            (read.verified.len(), alarms)
        };
        let (n, alarms) = run(None);
        assert_eq!((n, alarms.len()), (4, 0), "{alarms:?}");
        let (n, alarms) = run(Some(3));
        assert_eq!(n, 3);
        assert!(
            alarms
                .iter()
                .any(|x| x.id == AlarmId::Led1 && x.detail == "box seq gap: 2 then 4"),
            "{alarms:?}"
        );
    }
}

#[cfg(test)]
mod inclusion_tests {
    use super::*;

    #[test]
    fn formats_71_31_claims_are_read_from_served_rows() {
        let h = |b: u8| format!("0x{}", hex::encode([b; 32]));
        let row = serde_json::json!({"seq": 2, "tag": h(1), "leaf": h(2), "epoch": 2, "idx": 179});
        let c = claim_of("s seq 2", &row).unwrap().unwrap();
        assert_eq!((c.epoch, c.idx, c.tag, c.leaf), (2, 179, [1; 32], [2; 32]));
        // Pending: no epoch yet (absent or null), never a claim and never a pass.
        assert!(claim_of("p", &serde_json::json!({"seq": 1}))
            .unwrap()
            .is_none());
        assert!(claim_of("p", &serde_json::json!({"seq": 1, "epoch": null}))
            .unwrap()
            .is_none());
        // A row naming an epoch with an unreadable claim is refused (read_ledger alarms W-LED-12).
        for bad in [
            serde_json::json!({"epoch": 2, "idx": 1, "tag": h(1)}),
            serde_json::json!({"epoch": 2, "tag": h(1), "leaf": h(2)}),
            serde_json::json!({"epoch": 0, "idx": 1, "tag": h(1), "leaf": h(2)}),
            serde_json::json!({"epoch": "2", "idx": 1, "tag": h(1), "leaf": h(2)}),
            serde_json::json!({"epoch": 2, "idx": 1, "tag": hex::encode([1u8; 32]), "leaf": h(2)}),
        ] {
            assert!(claim_of("b", &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn formats_71_31_a_malformed_ledger_pin_fails_the_run_before_any_read() {
        let d = std::env::temp_dir().join(format!("caphub-incl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let store =
            caphub_verify::ledger::public::Store::open(d.to_str().unwrap(), Duration::from_secs(1))
                .unwrap();
        let pin: pb_formats::ledger::LedgerRootKeyPin = serde_json::from_value(serde_json::json!({
            "v": 1, "log_id": "pb-ledger-dev-2",
            "keys": [{"from_epoch": 1, "root_key_id": "00".repeat(32),
                      "public_key": "AA", "kms_key_arn": "arn:aws:kms:eu-central-1:0:key/x"}]
        }))
        .unwrap();
        let claims = vec![caphub_verify::ledger::public::Claim {
            subject: "s seq 1".into(),
            epoch: 1,
            idx: 0,
            tag: [1; 32],
            leaf: [2; 32],
        }];
        let mut alarms = Vec::new();
        // A malformed pin is refused before anything is read (exit 2, never a pass).
        assert!(check_inclusion_claims(&store, &pin, &claims, &mut alarms).is_err());
        assert!(alarms.is_empty());
    }
}
