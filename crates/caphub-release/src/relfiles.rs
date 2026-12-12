//! Release files that this tool alone writes and that arrive through a reviewed commit (FORMATS §71.18,
//! §71.19, §71.21, §71.27): `release/box-config.<log>.json` and `release/historic-certs.<log>.json`.
//! Both are canonical JSON with no trailing newline, so every value has one spelling and the committed
//! bytes are what build.sh hashes into `BuildManifest.box_config_sha256`.

use pb_formats::canonical::canonical_bytes;
use pb_formats::releaselog::{check_mode_a_kms_arns, HistoricCerts, ModeAListError};
use pb_formats::{Hash32, FORMAT_VERSION};
use serde_json::Value;

use crate::kinds::{KindError, LogName};

fn bad<T>(m: impl Into<String>) -> Result<T, KindError> {
    Err(KindError::Bad(m.into()))
}

/// The message for a refused mode A key list (§71.17).
pub fn mode_a_message(e: &ModeAListError) -> String {
    match e {
        ModeAListError::Empty => "rulebook_mode_a_kms_arns is empty".into(),
        ModeAListError::NotAKeyArn(a) => format!(
            "rulebook_mode_a_kms_arns: {a:?} is not a KMS key ARN (arn:aws:kms:<region>:<12 digits>:key/<lowercase id>, never an alias)"
        ),
        ModeAListError::Duplicate(a) => format!("rulebook_mode_a_kms_arns lists {a} twice"),
        ModeAListError::DoesNotExtend => "rulebook_mode_a_kms_arns does not extend the previous list: keys are only appended, oldest first, and never removed or reordered (§71.17)".into(),
    }
}

/// Key names that never belong in a public config (§71.18: public values only). A best-effort guard
/// against an obvious paste, not a guarantee: review of the committed file is what keeps secrets out.
const SECRET_WORDS: [&str; 6] = [
    "secret",
    "password",
    "passphrase",
    "private",
    "token",
    "credential",
];

fn no_secrets(v: &Value, path: &str) -> Result<(), KindError> {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                let lk = k.to_ascii_lowercase();
                // A `*_arn` field holding an ARN names a resource (e.g. the passphrase KMS key), it holds no secret.
                let names_a_resource = lk.ends_with("_arn")
                    && x.as_str().is_some_and(|s| {
                        s.starts_with("arn:aws:") && !s.contains(char::is_whitespace)
                    });
                if let Some(w) = SECRET_WORDS
                    .iter()
                    .find(|w| !names_a_resource && lk.contains(*w))
                {
                    return bad(format!(
                        "{path}.{k}: a box config holds public values only, never a {w}"
                    ));
                }
                no_secrets(x, &format!("{path}.{k}"))?;
            }
            Ok(())
        }
        Value::Array(a) => a
            .iter()
            .enumerate()
            .try_for_each(|(i, x)| no_secrets(x, &format!("{path}[{i}]"))),
        Value::String(s) if s.contains("PRIVATE KEY") => bad(format!(
            "{path}: holds a private key; a box config is public values only"
        )),
        _ => Ok(()),
    }
}

/// §71.27 and box-main's `BucketLock::validate`: exactly one of `days`/`years`, each a u32 above 0;
/// FORMATS §71.115 / §71.118: COMPLIANCE keeps objects at least 3653 days or 10 years on the prod log and at least 365
/// days or 1 year on the `dev` log; production must be COMPLIANCE. Same rule as box-main.
fn check_lock(cfg: &Value, log: LogName) -> Result<(), KindError> {
    let Some(lock) = cfg.pointer("/aws/signing_bucket_lock") else {
        return bad("aws.signing_bucket_lock is missing");
    };
    let mode = lock.get("mode").and_then(Value::as_str);
    let num = |k: &str| {
        lock.get(k)
            .filter(|v| !v.is_null())
            .map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok()))
    };
    // §71.118 (refines §71.115): prod needs 3653 days or 10 years (each at least 10 calendar years; 3650 days is
    // short); other logs 365 days or 1 year. Days and years are compared as given, never converted.
    let (min_days, min_years) = if log == LogName::Prod {
        (3653, 10)
    } else {
        (365, 1)
    };
    let long_enough =
        match (num("days"), num("years")) {
            (Some(Some(d)), None) if d > 0 => d >= min_days,
            (None, Some(Some(y))) if y > 0 => y >= min_years,
            _ => return bad(
                "aws.signing_bucket_lock needs exactly one of days or years, from 1 to 4294967295",
            ),
        };
    match (log, mode) {
        (_, Some("COMPLIANCE")) if long_enough => Ok(()),
        (_, Some("COMPLIANCE")) => {
            bad("aws.signing_bucket_lock: COMPLIANCE must keep objects at least 3653 days or 10 years on prod, 365 days or 1 year on dev (§71.118)")
        }
        (LogName::Prod, _) => {
            bad("prod: aws.signing_bucket_lock must be COMPLIANCE for at least 10 years (§71.27)")
        }
        (LogName::Dev, Some("GOVERNANCE")) => Ok(()),
        (LogName::Dev, _) => bad("aws.signing_bucket_lock.mode must be COMPLIANCE or GOVERNANCE"),
    }
}

/// The checks every box config passes: an object naming `log`, a valid mode A list (extending
/// `previous` when given), the signing-bucket lock, and no obvious secrets. Returns the mode A list.
fn check_value(
    cfg: &Value,
    log: LogName,
    previous: Option<&[String]>,
) -> Result<Vec<String>, KindError> {
    if !cfg.is_object() {
        return bad("a box config is a JSON object");
    }
    match cfg.get("log").and_then(Value::as_str) {
        Some(l) if l == log.as_str() => {}
        Some(l) => {
            return bad(format!(
                "this box config names the {l} log, not {}",
                log.as_str()
            ))
        }
        None => return bad("a box config names its log (\"log\": \"prod\" or \"dev\", §71.27)"),
    }
    let arns: Vec<String> = match cfg.get("rulebook_mode_a_kms_arns") {
        Some(v) => serde_json::from_value(v.clone()).map_err(|_| {
            KindError::Bad("rulebook_mode_a_kms_arns must be a list of strings".into())
        })?,
        None => return bad("rulebook_mode_a_kms_arns is missing (§71.17)"),
    };
    check_mode_a_kms_arns(&arns, previous).map_err(|e| KindError::Bad(mode_a_message(&e)))?;
    check_lock(cfg, log)?;
    no_secrets(cfg, "config")?;
    Ok(arns)
}

/// A committed `box-config.<log>.json`, as `draft release` reads it: it must be exactly the bytes this
/// tool writes (canonical, no newline), so a hand edit is caught here rather than only in review.
pub fn read_box_config(bytes: &[u8], log: LogName) -> Result<Vec<String>, KindError> {
    let cfg: Value =
        serde_json::from_slice(bytes).map_err(|e| KindError::Bad(format!("box config: {e}")))?;
    let arns = check_value(&cfg, log, None)?;
    if canonical_bytes(&cfg).ok().as_deref() != Some(bytes) {
        return bad("the box config is not in the form this tool writes (canonical JSON, no trailing newline): rewrite it with `caphub sign pin box-config`");
    }
    Ok(arns)
}

/// The bytes of a new `box-config.<log>.json` from a draft. With `previous` (the committed file being
/// replaced), the new mode A list must extend the old one (§71.15, §71.17).
pub fn write_box_config(
    draft: &[u8],
    log: LogName,
    previous: Option<&[u8]>,
) -> Result<Vec<u8>, KindError> {
    let prev = previous.map(|p| read_box_config(p, log)).transpose()?;
    let cfg: Value = serde_json::from_slice(draft)
        .map_err(|e| KindError::Bad(format!("box config draft: {e}")))?;
    check_value(&cfg, log, prev.as_deref())?;
    canonical_bytes(&cfg).map_err(|e| KindError::Bad(format!("box config: {e}")))
}

/// The SHA-256 of a certificate's DER. PEM is refused rather than guessed at: give the DER file.
pub fn cert_sha256(der: &[u8]) -> Result<Hash32, KindError> {
    if der.starts_with(b"-----BEGIN") {
        return bad("give the certificate as DER, not PEM (openssl x509 -outform der)");
    }
    if der.len() < 64 || der[0] != 0x30 {
        return bad("not a DER certificate (an ASN.1 SEQUENCE)");
    }
    Ok(Hash32::of(der))
}

/// The bytes of `historic-certs.<log>.json` (§71.19, §71.21): the previous file's hashes (if any)
/// plus `add`, sorted and unique. Listing is the only way a wildcard certificate stops alarming, so the
/// file only changes through a reviewed commit with the user's approval.
pub fn write_historic_certs(
    log: LogName,
    previous: Option<&[u8]>,
    add: &[Hash32],
) -> Result<Vec<u8>, KindError> {
    let mut all = std::collections::BTreeSet::new();
    if let Some(p) = previous {
        let h = read_historic_certs(p, log)?;
        all.extend(h.cert_sha256.into_iter().map(|x| x.0));
    }
    for h in add {
        if !h.is_valid() {
            return bad(format!("{} is not 64 lowercase hex", h.0));
        }
        if !all.insert(h.0.clone()) {
            return bad(format!("{} is already listed", h.0));
        }
    }
    if all.is_empty() {
        return bad("no certificates to list");
    }
    let file = HistoricCerts {
        v: FORMAT_VERSION,
        log: log.as_str().into(),
        cert_sha256: all.into_iter().map(Hash32).collect(),
    };
    canonical_bytes(&file).map_err(|e| KindError::Bad(format!("historic certs: {e}")))
}

/// A committed `historic-certs.<log>.json`: its own log, sorted, unique, lowercase, canonical bytes.
pub fn read_historic_certs(bytes: &[u8], log: LogName) -> Result<HistoricCerts, KindError> {
    let h: HistoricCerts = serde_json::from_slice(bytes)
        .map_err(|e| KindError::Bad(format!("historic certs: {e}")))?;
    if h.v != FORMAT_VERSION {
        return bad(format!("historic certs: unknown version {}", h.v));
    }
    if h.log != log.as_str() {
        return bad(format!(
            "historic certs for the {} log, not {}",
            h.log,
            log.as_str()
        ));
    }
    if !h.cert_sha256.iter().all(Hash32::is_valid)
        || !h.cert_sha256.windows(2).all(|w| w[0].0 < w[1].0)
    {
        return bad("historic certs: cert_sha256 must be sorted, unique, 64 lowercase hex");
    }
    if canonical_bytes(&h).ok().as_deref() != Some(bytes) {
        return bad("historic certs: not canonical JSON without a trailing newline");
    }
    Ok(h)
}
