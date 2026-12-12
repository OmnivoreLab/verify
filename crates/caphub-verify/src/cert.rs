//! `caphub verify cert` (SPEC "Watchers: Keys-page certificate"; FORMATS §33.2 as ruled by the
//! contracts owner): every publicly logged certificate for a keys host must carry an attested box
//! TLS key. FORMATS §69.7: a certificate is judged by when it was issued: legitimate if its SPKI
//! was attested for a box version that was activated and not switched off at its issue time
//! (notBefore, raised to any embedded SCT timestamp). Wildcards covering a keys host issued
//! before that host went live (the first activation) are reported as historic, but only with a
//! CT log's verified issue time, which a CA cannot backdate; until SCT signatures are checked
//! against pinned CT-log keys, none qualifies and they alarm. Any other logged certificate is an
//! alarm, whoever issued it.
//!
//! Sources of logged certificates are pluggable: a directory of DER/PEM files (offline, tests), or
//! a crt.sh-style endpoint (configurable; only the public host names are sent).

use std::collections::{BTreeMap, BTreeSet};

use pb_formats::attestation::AttestationResponse;
use pb_formats::common::{Hash32, FORMAT_VERSION};
use pb_formats::releaselog::ArchivedAttestation;
use pb_releaselog::LogReport;

use crate::attestation::{verify_document, AttestRefusal, CheckTime};

/// A certificate found in a public log.
#[derive(Clone, Debug)]
pub struct LoggedCert {
    /// Where it came from (log entry id, file name), for the operator.
    pub source: String,
    pub der: Vec<u8>,
}

/// A logged certificate that does not carry an attested box key.
#[derive(Clone, Debug, PartialEq)]
pub struct Unexpected {
    pub source: String,
    /// SHA-256 of its SubjectPublicKeyInfo, or None if the certificate does not parse.
    pub spki_sha256: Option<Hash32>,
    pub subject: String,
}

/// The TLS key a stored attestation binds (FORMATS §10 user_data[0..32]), if the document verifies
/// at its own timestamp (§25.2) and its PCR0 was activated in the
/// verified release log; returned with that PCR0.
pub fn attested_tls_spki(
    resp: &AttestationResponse,
    roots: &[Vec<u8>],
    log: &LogReport,
) -> Result<(Hash32, String), String> {
    if resp.v != FORMAT_VERSION {
        return Err(AttestRefusal::Version(resp.v).to_string());
    }
    let doc = resp
        .document
        .decode()
        .map_err(|_| "document is not base64url".to_string())?;
    let d =
        verify_document(&doc, roots, CheckTime::DocumentTimestamp).map_err(|e| e.to_string())?;
    let ud = d
        .user_data
        .as_deref()
        .filter(|u| u.len() == 64)
        .ok_or_else(|| AttestRefusal::UserDataLen.to_string())?;
    let pcr0 = hex::encode(d.pcrs[&0]);
    // Ever activated: whether it was active when a certificate was issued is judged per
    // certificate (§69.7).
    if !log.activations.iter().any(|a| a.pcr0 == pcr0) {
        return Err(format!(
            "pcr0 {pcr0} was never activated in the release log"
        ));
    }
    Ok((Hash32(hex::encode(&ud[..32])), pcr0))
}

/// What a certificate scan found (FORMATS §33.2, §69.7).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Judgement {
    /// Not issued for a box version that was activated and on at its issue time: alarms.
    pub unexpected: Vec<Unexpected>,
    /// Wildcards covering a keys host, issued before that host went live (the first activation's
    /// visible time) with a verified log time: reported as historic, not alarms (none until
    /// CT-log keys are pinned).
    pub historic: Vec<Unexpected>,
    /// Certificates on the log's pinned list (each without an attested box key, e.g. Cloudflare
    /// Universal SSL), with why: reported, not alarms.
    pub known: Vec<(Unexpected, String)>,
}

/// A pinned certificate, pinned three ways so no other certificate can pass for it: the SHA-256 of
/// the issuer Name's DER (not its display string, which is unescaped), the serial (lowercase hex,
/// no leading zeros) and the SHA-256 of the leaf's SubjectPublicKeyInfo. The certificate and its
/// precertificate share all three, so both CT entries match; a look-alike issuer, a copied serial
/// or another key does not.
///
/// With `cert_sha256`, the certificate's full DER must also hash to it (FORMATS §71.19 wording;
/// and the keys-staging host): a later certificate on the same key
/// never passes, and neither does its precertificate (another DER), which then alarms.
/// With `only_host`, it is known only when that host is the ONLY host checked: CT results carry no
/// record of which host they were found for, so a run that also checks another host gets none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownCert {
    pub issuer_der_sha256: &'static str,
    pub serial: &'static str,
    pub spki_sha256: &'static str,
    pub cert_sha256: Option<&'static str>,
    pub only_host: Option<&'static str>,
    pub why: &'static str,
}

fn serial_hex(x: &x509_parser::certificate::X509Certificate<'_>) -> String {
    let h = hex::encode(x.raw_serial());
    let t = h.trim_start_matches('0');
    if t.is_empty() {
        "0".into()
    } else {
        t.to_string()
    }
}

/// FORMATS §69.7: a certificate is legitimate if its SPKI was attested for a box version that was
/// activated and not switched off at its issue time (visible times, §36). The CA-written issue
/// time (notBefore, raised to any embedded SCT) counts only within a version's still-open period;
/// a closed period needs a verified log time. `attested` maps each attested TLS SPKI to the
/// PCR0(s) it was attested for.
pub fn judge_certs(
    certs: &[LoggedCert],
    attested: &BTreeMap<Hash32, BTreeSet<String>>,
    log: &LogReport,
    hosts: &[String],
    known: &[KnownCert],
    archived: &BTreeMap<Hash32, BTreeSet<String>>,
) -> Judgement {
    let go_live = log.activations.first().map(|a| a.stored_at);
    let mut j = Judgement::default();
    for c in certs {
        // Exactly one certificate: trailing bytes (e.g. a second, rogue certificate) make the
        // entry unparseable, so it alarms instead of being judged by its first certificate.
        let parsed = x509_parser::parse_x509_certificate(&c.der)
            .ok()
            .filter(|(rest, _)| rest.is_empty())
            .map(|(_, x)| x);
        let spki = parsed
            .as_ref()
            .map(|x| Hash32::of(x.tbs_certificate.subject_pki.raw));
        let subject = parsed
            .as_ref()
            .map(|x| x.subject().to_string())
            .unwrap_or_else(|| "<unparseable>".into());
        let u = Unexpected {
            source: c.source.clone(),
            spki_sha256: spki.clone(),
            subject,
        };
        let Some(x) = parsed.as_ref() else {
            j.unexpected.push(u);
            continue;
        };
        let issuer = Hash32::of(x.tbs_certificate.issuer.as_raw());
        let serial = serial_hex(x);
        let cert_sha256 = Hash32::of(&c.der);
        if let Some(k) = known.iter().find(|k| {
            issuer.0 == k.issuer_der_sha256
                && serial == k.serial
                && spki.as_ref().is_some_and(|s| s.0 == k.spki_sha256)
                && k.cert_sha256.is_none_or(|h| cert_sha256.0 == h)
                && k.only_host
                    .is_none_or(|h| !hosts.is_empty() && hosts.iter().all(|x| x == h))
        }) {
            j.known.push((u, k.why.to_string()));
            continue;
        }
        // The issue time for judging an attested key: notBefore (written by the CA), raised to the
        // newest embedded SCT timestamp. SCT signatures are NOT verified here, so an SCT can only
        // make the time later (stricter), never earlier: it never helps a certificate pass.
        let not_before = x.validity().not_before.timestamp().saturating_mul(1000);
        let issued = latest_sct_ms(x).map_or(not_before, |s| not_before.max(s));
        // A CA-written time (notBefore, unverified SCTs) is trusted only for a version's period
        // that is still open: a backdate into a CLOSED period (a version since switched off, its
        // key presumed at risk) needs a CT log's verified time.
        let verified = verified_log_time_ms(x);
        let legit = spki
            .as_ref()
            .and_then(|h| attested.get(h))
            .is_some_and(|pcrs| {
                pcrs.iter().any(|p| {
                    log.box_version_periods.get(p).is_some_and(|periods| {
                        periods.iter().any(|(from, to)| match to {
                            None => *from <= issued,
                            Some(to) => verified.is_some_and(|t| *from <= t && t < *to),
                        })
                    })
                })
            });
        if legit {
            continue;
        }
        // A key a now switched-off version attested, proven by its archived attestation
        // (attestations/<pcr0>.json, re-verified): the certificate is ours if issued while that
        // version was activated and on. FORMATS §71.95: the CA-written time counts only in a still
        // OPEN period; a CLOSED period needs a verified SCT time (none until SCTs are checked
        // against pinned CT-log keys) or the reviewed historic-certs list. Else an alarm.
        let ours = spki
            .as_ref()
            .and_then(|h| archived.get(h))
            .and_then(|pcrs| {
                pcrs.iter().find(|p| {
                    log.box_version_periods.get(*p).is_some_and(|periods| {
                        periods.iter().any(|(from, to)| match to {
                            None => *from <= issued,
                            Some(to) => verified.is_some_and(|t| *from <= t && t < *to),
                        })
                    })
                })
            });
        if let Some(p) = ours {
            j.known.push((
                u,
                format!("historic, ours: key attested by box version {p} (archived attestation), issued while it was on"),
            ));
            continue;
        }
        // Historic needs an issue time before go-live that the CA cannot forge: a CT log's verified
        // signed timestamp. Until SCTs are verified against pinned CT-log keys, nothing is
        // historic: a pre-go-live wildcard alarms like any other (fail closed).
        let historic = verified_log_time_ms(x).is_some_and(|t| go_live.is_none_or(|g| t < g))
            && covers_by_wildcard(x, hosts);
        if historic {
            j.historic.push(u);
        } else {
            j.unexpected.push(u);
        }
    }
    j
}

/// Whether a certificate names `*.<parent>` (SAN DNS name, or the subject CN) for a keys host's
/// parent (FORMATS §44.3).
fn covers_by_wildcard(x: &x509_parser::certificate::X509Certificate<'_>, hosts: &[String]) -> bool {
    let mut names: Vec<String> = x
        .subject()
        .iter_common_name()
        .filter_map(|cn| cn.as_str().ok().map(str::to_ascii_lowercase))
        .collect();
    if let Ok(Some(san)) = x.subject_alternative_name() {
        for n in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(d) = n {
                names.push(d.to_ascii_lowercase());
            }
        }
    }
    hosts.iter().any(|h| {
        h.to_ascii_lowercase()
            .split_once('.')
            // A parent of at least two labels: a host at a registrable apex never makes `*.dev`
            // (a public suffix) count.
            .filter(|(_, parent)| parent.contains('.'))
            .is_some_and(|(_, parent)| names.iter().any(|n| n.strip_prefix("*.") == Some(parent)))
    })
}

/// The newest embedded SCT timestamp (RFC 6962, ms), UNVERIFIED, if the certificate carries any.
/// A timestamp beyond i64 counts as i64::MAX (the latest possible time: stricter).
fn latest_sct_ms(x: &x509_parser::certificate::X509Certificate<'_>) -> Option<i64> {
    x.extensions()
        .iter()
        .filter_map(|e| match e.parsed_extension() {
            x509_parser::extensions::ParsedExtension::SCT(list) => list
                .iter()
                .map(|s| i64::try_from(s.timestamp).unwrap_or(i64::MAX))
                .max(),
            _ => None,
        })
        .max()
}

/// The issue time a CT log vouches for with a verified signature. None until CT-log keys are
/// pinned and SCT signatures are checked (pending a contract ruling), so nothing is "historic".
fn verified_log_time_ms(_x: &x509_parser::certificate::X509Certificate<'_>) -> Option<i64> {
    None
}

/// Loads every file in `dir`: each must be a regular `.der`, `.crt`, `.cer` or `.pem` file (any
/// case) of at most 64 KiB. Any other entry is an error, never silently skipped: a skipped file
/// could be the rogue certificate.
pub fn certs_from_dir(dir: &std::path::Path) -> Result<Vec<LoggedCert>, String> {
    let mut out = Vec::new();
    let mut names = std::fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    names.sort_by_key(|e| e.file_name());
    for e in names {
        let p = e.path();
        let ext = p
            .extension()
            .and_then(|x| x.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "der" | "crt" | "cer" | "pem") {
            return Err(format!(
                "{}: not a certificate file (.der/.crt/.cer/.pem)",
                crate::cli::clean(p.display())
            ));
        }
        let m = std::fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if !m.file_type().is_file() || m.len() > 64 * 1024 {
            return Err(format!(
                "{}: not a regular file of at most 64 KiB",
                p.display()
            ));
        }
        let b = std::fs::read(&p).map_err(|e| e.to_string())?;
        let der = if b.starts_with(b"-----BEGIN") {
            crate::attestation::pem_to_der(&b)
                .ok_or_else(|| format!("{}: not a single PEM certificate", p.display()))?
        } else {
            b
        };
        out.push(LoggedCert {
            source: p
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            der,
        });
    }
    Ok(out)
}

/// Largest archived attestation file read (an ArchivedAttestation is a few KiB).
pub const MAX_ARCHIVED_ATTESTATION: u64 = 256 * 1024;

/// An archived attestation (`releaselog::ArchivedAttestation`, release-log bucket
/// `attestations/<pcr0>.json`, FORMATS §71.95): `document` is the only authority, re-verified,
/// never trusted for what the file claims. The document must chain to `roots` (the AWS Nitro root
/// only) at its own timestamp; its PCR0 must equal the file's `pcr0` and `pcr0` (the object key);
/// `activation_seq` must be an Activation of that pcr0 in the verified log, `log_id` the log's id,
/// and `document_sha256` the document's hash. Returns the TLS SPKI SHA-256 it binds.
pub fn archived_tls_spki(
    file: &[u8],
    pcr0: &str,
    roots: &[Vec<u8>],
    log: &LogReport,
) -> Result<Hash32, String> {
    let a: ArchivedAttestation =
        pb_formats::canonical::from_slice_checked(file).map_err(|e| e.to_string())?;
    if a.v != 1 {
        return Err(AttestRefusal::Version(a.v).to_string());
    }
    if a.pcr0 != pcr0 {
        return Err(format!(
            "the file names pcr0 {} but is stored as {pcr0}",
            a.pcr0
        ));
    }
    if a.log_id != log.log_id {
        return Err(format!("log_id {} is not the verified log's", a.log_id.0));
    }
    if !log
        .activations
        .iter()
        .any(|x| x.seq == a.activation_seq && x.pcr0 == pcr0)
    {
        return Err(format!(
            "activation_seq {} is not an Activation of pcr0 {pcr0} in the release log",
            a.activation_seq
        ));
    }
    let doc = a
        .document
        .decode()
        .map_err(|_| "document is not base64url".to_string())?;
    if Hash32::of(&doc) != a.document_sha256 {
        return Err("document_sha256 does not match the document".to_string());
    }
    let d =
        verify_document(&doc, roots, CheckTime::DocumentTimestamp).map_err(|e| e.to_string())?;
    let got = d
        .pcrs
        .get(&0)
        .map(hex::encode)
        .ok_or_else(|| "document has no PCR0".to_string())?;
    if got != pcr0 {
        return Err(format!("document PCR0 {got} is not the file's {pcr0}"));
    }
    let ud = d
        .user_data
        .as_deref()
        .filter(|u| u.len() == 64)
        .ok_or_else(|| AttestRefusal::UserDataLen.to_string())?;
    Ok(Hash32(hex::encode(&ud[..32])))
}

/// Reads `<dir>/attestations/<pcr0>.json` for every PCR0 the log ever activated (current or
/// switched off) and maps each verified TLS SPKI to its PCR0(s). A missing file proves nothing;
/// an unreadable or unverifiable one is reported and proves nothing either (its certificates
/// then alarm), never silently trusted.
pub fn archived_keys(
    dir: &std::path::Path,
    roots: &[Vec<u8>],
    log: &LogReport,
) -> (BTreeMap<Hash32, BTreeSet<String>>, Vec<String>) {
    let mut keys: BTreeMap<Hash32, BTreeSet<String>> = BTreeMap::new();
    let mut problems = Vec::new();
    let pcrs: BTreeSet<&str> = log.activations.iter().map(|a| a.pcr0.as_str()).collect();
    for pcr0 in pcrs {
        if pcr0.len() != 96 || !pcr0.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            continue;
        }
        let path = dir.join("attestations").join(format!("{pcr0}.json"));
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                problems.push(format!("{pcr0}: {e}"));
                continue;
            }
        };
        if !meta.file_type().is_file() || meta.len() > MAX_ARCHIVED_ATTESTATION {
            problems.push(format!("{pcr0}: not a regular file of at most 256 KiB"));
            continue;
        }
        match std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|b| archived_tls_spki(&b, pcr0, roots, log))
        {
            Ok(h) => {
                keys.entry(h).or_default().insert(pcr0.to_string());
            }
            Err(e) => problems.push(format!("{pcr0}: {e}")),
        }
    }
    (keys, problems)
}
