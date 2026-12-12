//! CloudTrail log-file integrity (ALARMS.md W-AWS-9: "an hourly digest is missing", plus the digest
//! chain, signatures and log-file hashes).
//!
//! AWS writes one digest file an hour, listing the log files of that hour with the SHA-256 of each
//! (uncompressed), chained to the previous digest by its S3 object and signature, and signed over
//! `digestEndTime \n bucket/object \n hex(SHA-256(uncompressed digest)) \n previousDigestSignature`
//! ("null" for the first). The signature is hex in the object's `signature` metadata, its algorithm in
//! `signature-algorithm` (AWS: `SHA256withRSA`; aws-gate: `Ed25519`).
//!
//! Pure: the I/O layer lists and fetches the files (decompressing them) and supplies the public keys
//! by fingerprint (AWS: `cloudtrail:ListPublicKeys`; aws-gate: `/_gate/trail/digest-key`).

use crate::alarm::{Alarm, AlarmId};
use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::signature::{UnparsedPublicKey, ED25519, RSA_PKCS1_2048_8192_SHA256};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// A digest public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestKey {
    /// AWS: RSA, DER `RSAPublicKey` as `ListPublicKeys` returns it.
    RsaPkcs1Sha256(Vec<u8>),
    /// aws-gate: raw 32-byte Ed25519 key.
    Ed25519(Vec<u8>),
}

/// One fetched digest file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestFile {
    pub bucket: String,
    pub key: String,
    pub uncompressed: Vec<u8>,
    /// Object metadata `signature` (hex) and `signature-algorithm` (S3 headers
    /// `x-amz-meta-signature`, `x-amz-meta-signature-algorithm`).
    pub signature_hex: String,
    pub signing_algorithm: String,
}

/// One delivered log file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFile {
    pub key: String,
    /// SHA-256 hex of the uncompressed file.
    pub sha256_hex: String,
}

fn alarm(subject: impl Into<String>, detail: impl Into<String>) -> Alarm {
    Alarm {
        id: AlarmId::Aws9,
        subject: subject.into(),
        detail: detail.into(),
        halt: None,
    }
}

fn time_ms(v: &Value, k: &str) -> Option<i64> {
    v.get(k)
        .and_then(Value::as_str)
        .and_then(crate::trail::parse_time_ms)
}

fn opt_str(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

struct Parsed {
    file: DigestFile,
    start_ms: i64,
    end_ms: i64,
    end_raw: String,
    prev_object: Option<String>,
    prev_signature: Option<String>,
    fingerprint: String,
    logs: Vec<(String, String)>,
}

fn parse(f: &DigestFile) -> Result<Parsed, String> {
    let v: Value =
        serde_json::from_slice(&f.uncompressed).map_err(|_| "digest is not JSON".to_string())?;
    let end_raw = opt_str(&v, "digestEndTime").ok_or("digestEndTime missing")?;
    let start_ms = time_ms(&v, "digestStartTime").ok_or("digestStartTime missing or bad")?;
    let end_ms = crate::trail::parse_time_ms(&end_raw).ok_or("digestEndTime bad")?;
    if opt_str(&v, "digestS3Object").as_deref() != Some(f.key.as_str())
        || opt_str(&v, "digestS3Bucket").as_deref() != Some(f.bucket.as_str())
    {
        return Err("digest names another bucket/object than where it was found".into());
    }
    let logs = v
        .get("logFiles")
        .and_then(Value::as_array)
        .ok_or("logFiles missing")?
        .iter()
        .map(
            |l| match (opt_str(l, "s3Object"), opt_str(l, "hashValue")) {
                (Some(o), Some(h)) => Ok((o, h.to_ascii_lowercase())),
                _ => Err("logFiles entry without s3Object/hashValue".to_string()),
            },
        )
        .collect::<Result<_, _>>()?;
    Ok(Parsed {
        file: f.clone(),
        start_ms,
        end_ms,
        end_raw,
        prev_object: opt_str(&v, "previousDigestS3Object"),
        prev_signature: opt_str(&v, "previousDigestSignature"),
        fingerprint: opt_str(&v, "digestPublicKeyFingerprint")
            .ok_or("digestPublicKeyFingerprint missing")?,
        logs,
    })
}

/// The string CloudTrail signs for a digest.
pub fn string_to_sign(
    end_raw: &str,
    bucket: &str,
    key: &str,
    uncompressed: &[u8],
    prev_sig: Option<&str>,
) -> String {
    format!(
        "{end_raw}\n{bucket}/{key}\n{}\n{}",
        hex::encode(digest(&SHA256, uncompressed).as_ref()),
        prev_sig.unwrap_or("null")
    )
}

fn verify(p: &Parsed, keys: &BTreeMap<String, DigestKey>) -> Result<(), String> {
    let key = keys
        .get(&p.fingerprint)
        .ok_or_else(|| format!("unknown signing key {}", p.fingerprint))?;
    let sig = hex::decode(&p.file.signature_hex).map_err(|_| "signature is not hex".to_string())?;
    let msg = string_to_sign(
        &p.end_raw,
        &p.file.bucket,
        &p.file.key,
        &p.file.uncompressed,
        p.prev_signature.as_deref(),
    );
    let ok = match (key, p.file.signing_algorithm.as_str()) {
        (DigestKey::RsaPkcs1Sha256(k), "SHA256withRSA") => {
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, k)
                .verify(msg.as_bytes(), &sig)
                .is_ok()
        }
        (DigestKey::Ed25519(k), "Ed25519") => UnparsedPublicKey::new(&ED25519, k)
            .verify(msg.as_bytes(), &sig)
            .is_ok(),
        (_, alg) => return Err(format!("signing algorithm {alg} does not match the key")),
    };
    if ok {
        Ok(())
    } else {
        Err("bad signature".into())
    }
}

/// `..._<YYYYMMDDTHHMMZ>_<id>.json.gz` → Unix ms of that minute (the delivery file's time).
pub fn log_key_time_ms(key: &str) -> Option<i64> {
    let name = key.rsplit('/').next()?;
    let stamp = name
        .split('_')
        .find(|p| p.len() == 14 && p.is_ascii() && p.ends_with('Z') && p.as_bytes()[8] == b'T')?;
    let iso = format!(
        "{}-{}-{}T{}:{}:00Z",
        &stamp[0..4],
        &stamp[4..6],
        &stamp[6..8],
        &stamp[9..11],
        &stamp[11..13]
    );
    crate::trail::parse_time_ms(&iso)
}

/// W-AWS-9 over the digests and log files of one trail. `slack_ms` allows for delivery delay.
pub fn check(
    digests: &[DigestFile],
    logs: &[LogFile],
    keys: &BTreeMap<String, DigestKey>,
    now_ms: i64,
    slack_ms: i64,
) -> Vec<Alarm> {
    check_verified(digests, logs, keys, now_ms, slack_ms).0
}

/// For HISTORIC trail files (days that are not contiguous with the run's window, e.g. around an
/// activation): the keys of the delivered log files that a digest WITH A VALID SIGNATURE lists
/// with a matching SHA-256. No chain, gap or freshness checks (non-contiguous days cannot pass
/// them); every digest that fails to parse or verify is reported (W-AWS-9) and vouches for nothing.
/// A file a valid digest lists is W-AWS-9 when its hash differs, or when it is missing although
/// it lies in what was read (`in_scope`: a digest near midnight may list a file of a day not read).
pub fn verified_by_signature(
    digests: &[DigestFile],
    logs: &[LogFile],
    keys: &BTreeMap<String, DigestKey>,
    in_scope: &dyn Fn(&str) -> bool,
) -> (BTreeSet<String>, Vec<Alarm>) {
    let delivered: BTreeMap<&str, &str> = logs
        .iter()
        .map(|l| (l.key.as_str(), l.sha256_hex.as_str()))
        .collect();
    let mut ok = BTreeSet::new();
    let mut alarms = Vec::new();
    for f in digests {
        match parse(f).and_then(|p| verify(&p, keys).map(|()| p)) {
            Ok(p) => {
                for (o, h) in &p.logs {
                    match delivered.get(o.as_str()) {
                        Some(d) if d.eq_ignore_ascii_case(h) => {
                            ok.insert(o.clone());
                        }
                        Some(_) => alarms.push(alarm(
                            format!("log {o}"),
                            format!("its SHA-256 differs from digest {}", f.key),
                        )),
                        None if in_scope(o) => alarms.push(alarm(
                            format!("log {o}"),
                            format!("listed in digest {} but missing", f.key),
                        )),
                        None => {}
                    }
                }
            }
            Err(e) => alarms.push(alarm(format!("digest {}", f.key), e)),
        }
    }
    (ok, alarms)
}

/// Every log object any parseable digest lists (signature NOT checked: this only says what to
/// read; [`check`] still verifies each digest and each file's hash). A digest just after 00:00Z
/// lists files in the previous day's folder, which a reader of the window's days did not read.
pub fn listed_log_keys(digests: &[DigestFile]) -> BTreeSet<String> {
    digests
        .iter()
        .filter_map(|f| parse(f).ok())
        .flat_map(|p| p.logs.into_iter().map(|(o, _)| o))
        .collect()
}

/// As [`check`], and also the keys of the delivered log files that a VERIFIED digest lists with a
/// matching SHA-256: the only files whose events may feed the other checks (ALARMS.md "Reader
/// requirement").
pub fn check_verified(
    digests: &[DigestFile],
    logs: &[LogFile],
    keys: &BTreeMap<String, DigestKey>,
    now_ms: i64,
    slack_ms: i64,
) -> (Vec<Alarm>, BTreeSet<String>) {
    let mut out = Vec::new();
    let mut verified_logs = BTreeSet::new();
    let mut parsed: Vec<Parsed> = Vec::new();
    for f in digests {
        match parse(f) {
            Ok(p) => match verify(&p, keys) {
                Ok(()) => parsed.push(p),
                Err(e) => out.push(alarm(format!("digest {}", f.key), e)),
            },
            Err(e) => out.push(alarm(format!("digest {}", f.key), e)),
        }
    }
    parsed.sort_by_key(|p| p.end_ms);

    // The chain: each digest names the previous one and its signature, and hours follow on.
    for w in parsed.windows(2) {
        let (a, b) = (&w[0], &w[1]);
        if b.prev_object.as_deref() != Some(a.file.key.as_str())
            || b.prev_signature.as_deref() != Some(a.file.signature_hex.as_str())
        {
            out.push(alarm(
                format!("digest {}", b.file.key),
                format!("does not chain to {}", a.file.key),
            ));
        }
        if b.start_ms != a.end_ms {
            out.push(alarm(
                format!("digest {}", b.file.key),
                format!(
                    "gap: previous digest ends {} ms before this one starts",
                    b.start_ms - a.end_ms
                ),
            ));
        }
    }
    let restarts = parsed
        .iter()
        .skip(1)
        .filter(|p| p.prev_object.is_none())
        .count();
    if restarts > 0 {
        out.push(alarm(
            "trail",
            format!("{restarts} digest(s) start a new chain (logging was restarted)"),
        ));
    }
    // Freshness: a digest at least every hour.
    match parsed.last() {
        None => out.push(alarm("trail", "no valid digest")),
        Some(last) if last.end_ms + 3_600_000 + slack_ms < now_ms => out.push(alarm(
            "trail",
            format!(
                "latest digest ends {} min ago",
                (now_ms - last.end_ms) / 60_000
            ),
        )),
        _ => {}
    }

    // Log files: every listed file exists with its hash; every delivered file is listed once its
    // hour is digested.
    let delivered: BTreeMap<&str, &str> = logs
        .iter()
        .map(|l| (l.key.as_str(), l.sha256_hex.as_str()))
        .collect();
    let mut listed = BTreeSet::new();
    for p in &parsed {
        for (o, h) in &p.logs {
            listed.insert(o.as_str());
            match delivered.get(o.as_str()) {
                None => out.push(alarm(
                    format!("log {o}"),
                    format!("listed in {} but missing", p.file.key),
                )),
                Some(d) if !d.eq_ignore_ascii_case(h) => {
                    out.push(alarm(format!("log {o}"), "hash differs from its digest"))
                }
                Some(_) => {
                    verified_logs.insert(o.clone());
                }
            }
        }
    }
    let covered_until = parsed.last().map(|p| p.end_ms).unwrap_or(i64::MIN);
    for l in logs {
        if !listed.contains(l.key.as_str())
            && match log_key_time_ms(&l.key) {
                Some(t) => t.saturating_add(slack_ms) < covered_until,
                // A delivered object without the time in its name can't be placed: if any digest
                // exists and none lists it, report it (security review: it could carry a planted
                // copy of a real event id).
                None => covered_until != i64::MIN,
            }
        {
            out.push(alarm(
                format!("log {}", l.key),
                "delivered but in no digest",
            ));
        }
    }
    (out, verified_logs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;

    const B: &str = "pb-trail";
    const H: i64 = 3_600_000;
    const T0: i64 = 1_796_637_600_000; // 2026-12-07T10:00:00Z

    fn iso(ms: i64) -> String {
        let t = time::OffsetDateTime::from_unix_timestamp(ms / 1000).unwrap();
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        )
    }

    fn log(n: i64) -> LogFile {
        let t = time::OffsetDateTime::from_unix_timestamp((T0 + n * 600_000) / 1000).unwrap();
        let stamp = format!(
            "{:04}{:02}{:02}T{:02}{:02}Z",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute()
        );
        LogFile {
            key: format!(
                "AWSLogs/1/CloudTrail/eu-central-1/x/1_CloudTrail_eu-central-1_{stamp}_abc.json.gz"
            ),
            sha256_hex: format!("{:064x}", n),
        }
    }

    struct Chain {
        kp: Ed25519KeyPair,
        files: Vec<DigestFile>,
    }

    impl Chain {
        fn new() -> Self {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            Chain {
                kp: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
                files: vec![],
            }
        }
        fn keys(&self) -> BTreeMap<String, DigestKey> {
            BTreeMap::from([(
                "fp".to_string(),
                DigestKey::Ed25519(self.kp.public_key().as_ref().to_vec()),
            )])
        }
        fn push(&mut self, start: i64, logs: &[&LogFile]) {
            let key = format!("AWSLogs/1/CloudTrail-Digest/d{}.json.gz", self.files.len());
            let prev = self.files.last();
            let body = json!({
                "digestStartTime": iso(start), "digestEndTime": iso(start + H),
                "digestS3Bucket": B, "digestS3Object": key,
                "previousDigestS3Object": prev.map(|p| p.key.clone()),
                "previousDigestSignature": prev.map(|p| p.signature_hex.clone()),
                "digestPublicKeyFingerprint": "fp",
                "logFiles": logs.iter().map(|l| json!({"s3Object": l.key, "hashValue": l.sha256_hex})).collect::<Vec<_>>(),
            })
            .to_string()
            .into_bytes();
            let msg = string_to_sign(
                &iso(start + H),
                B,
                &key,
                &body,
                prev.map(|p| p.signature_hex.as_str()),
            );
            let sig = hex::encode(self.kp.sign(msg.as_bytes()).as_ref());
            self.files.push(DigestFile {
                bucket: B.into(),
                key,
                uncompressed: body,
                signature_hex: sig,
                signing_algorithm: "Ed25519".into(),
            });
        }
    }

    fn details(a: &[Alarm]) -> Vec<String> {
        a.iter()
            .map(|a| format!("{}: {}", a.subject, a.detail))
            .collect()
    }

    #[test]
    fn good_chain_passes() {
        let (l0, l1, l2) = (log(0), log(1), log(7));
        let mut c = Chain::new();
        c.push(T0, &[&l0, &l1]);
        c.push(T0 + H, &[&l2]);
        let a = check(
            &c.files,
            &[l0, l1, l2],
            &c.keys(),
            T0 + 2 * H + 60_000,
            15 * 60_000,
        );
        assert!(a.is_empty(), "{:?}", details(&a));
        assert_eq!(log_key_time_ms(&log(1).key), Some(T0 + 600_000));
        // Security review: hostile names never panic (multi-byte characters in the stamp position).
        for k in [
            "x/111122223333_CloudTrail_eu-central-1_20150é0T1236Z_a.json.gz",
            "x/_ééééééé_",
            "x/_\u{10FFFF}\u{10FFFF}\u{10FFFF}TZ_",
        ] {
            assert_eq!(log_key_time_ms(k), None, "{k}");
        }
    }

    #[test]
    fn tampering_and_gaps_alarm() {
        let (l0, l1) = (log(0), log(7));
        let mut c = Chain::new();
        c.push(T0, &[&l0]);
        c.push(T0 + H, &[&l1]);
        let keys = c.keys();
        let now = T0 + 2 * H;
        let run = |files: &[DigestFile], logs: &[LogFile], now: i64| {
            details(&check(files, logs, &keys, now, 15 * 60_000))
        };

        // A log file changed after delivery.
        let mut bad = l1.clone();
        bad.sha256_hex = "ff".repeat(32);
        assert!(run(&c.files, &[l0.clone(), bad], now)
            .iter()
            .any(|d| d.contains("hash differs")));
        // A listed log file deleted.
        assert!(run(&c.files, std::slice::from_ref(&l1), now)
            .iter()
            .any(|d| d.contains("listed in")));
        // A delivered file no digest lists.
        let extra = log(3);
        assert!(run(&c.files, &[l0.clone(), l1.clone(), extra], now)
            .iter()
            .any(|d| d.contains("in no digest")));
        // A digest edited (signature fails).
        let mut f = c.files.clone();
        f[1].uncompressed = String::from_utf8(f[1].uncompressed.clone())
            .unwrap()
            .replace(&l1.sha256_hex, &"00".repeat(32))
            .into_bytes();
        assert!(run(&f, &[l0.clone(), l1.clone()], now)
            .iter()
            .any(|d| d.contains("bad signature")));
        // A digest removed from the middle of the chain.
        let mut c3 = Chain::new();
        c3.push(T0, &[]);
        c3.push(T0 + H, &[]);
        c3.push(T0 + 2 * H, &[]);
        let keys3 = c3.keys();
        let gap = vec![c3.files[0].clone(), c3.files[2].clone()];
        let d = details(&check(&gap, &[], &keys3, T0 + 3 * H, 15 * 60_000));
        assert!(
            d.iter().any(|x| x.contains("does not chain")) && d.iter().any(|x| x.contains("gap:")),
            "{d:?}"
        );
        // No new digest for too long (logging off or digests withheld).
        assert!(run(&c.files, &[l0.clone(), l1.clone()], T0 + 4 * H)
            .iter()
            .any(|d| d.contains("latest digest ends")));
        // Found under another key than it names; unknown key; wrong algorithm label.
        let mut f = c.files.clone();
        f[0].key = "elsewhere".into();
        assert!(run(&f, &[l0.clone(), l1.clone()], now)
            .iter()
            .any(|d| d.contains("another bucket/object")));
        let mut f = c.files.clone();
        f[0].signing_algorithm = "SHA256withRSA".into();
        assert!(run(&f, &[l0, l1], now)
            .iter()
            .any(|d| d.contains("does not match the key")));
        assert!(details(&check(&c.files, &[], &BTreeMap::new(), now, 0))
            .iter()
            .any(|d| d.contains("unknown signing key")));
        assert!(details(&check(&[], &[], &keys, now, 0))
            .iter()
            .any(|d| d.contains("no valid digest")));
    }

    // The AWS path: RSA PKCS#1 v1.5 SHA-256 over the same string.
    #[test]
    fn rsa_digest_verifies() {
        use aws_lc_rs::rsa::KeySize;
        use aws_lc_rs::signature::RsaKeyPair;
        let kp = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let body = json!({
            "digestStartTime": iso(T0), "digestEndTime": iso(T0 + H), "digestS3Bucket": B, "digestS3Object": "d",
            "previousDigestS3Object": null, "previousDigestSignature": null, "digestPublicKeyFingerprint": "rsa", "logFiles": []
        })
        .to_string()
        .into_bytes();
        let msg = string_to_sign(&iso(T0 + H), B, "d", &body, None);
        let mut sig = vec![0u8; kp.public_modulus_len()];
        kp.sign(
            &aws_lc_rs::signature::RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            msg.as_bytes(),
            &mut sig,
        )
        .unwrap();
        let keys = BTreeMap::from([(
            "rsa".to_string(),
            DigestKey::RsaPkcs1Sha256(kp.public_key().as_ref().to_vec()),
        )]);
        let f = DigestFile {
            bucket: B.into(),
            key: "d".into(),
            uncompressed: body,
            signature_hex: hex::encode(&sig),
            signing_algorithm: "SHA256withRSA".into(),
        };
        assert!(check(&[f], &[], &keys, T0 + H, 0).is_empty());
    }

    /// ALARMS.md "Reader requirement": only a log a VERIFIED digest lists with a matching hash is
    /// in check_verified's set; everything else stays out (and keeps its alarm).
    #[test]
    fn verified_set_holds_only_logs_a_verified_digest_vouches_for() {
        let good = log(1);
        let mut mismatched = log(2);
        let listed_by_bad = log(3);
        let unlisted = log(4);
        let mut c = Chain::new();
        c.push(T0, &[&good, &mismatched]);
        // A second digest, then its signature broken: what it lists is vouched for by nothing.
        c.push(T0 + H, &[&listed_by_bad]);
        let last = c.files.last_mut().unwrap();
        last.signature_hex.replace_range(
            0..2,
            if &last.signature_hex[0..2] == "00" {
                "11"
            } else {
                "00"
            },
        );
        // The delivered copy of `mismatched` differs from what its digest lists.
        mismatched.sha256_hex = format!("{:064x}", 99);
        let delivered = [
            good.clone(),
            mismatched.clone(),
            listed_by_bad.clone(),
            unlisted.clone(),
        ];
        let (alarms, set) = check_verified(&c.files, &delivered, &c.keys(), T0 + 2 * H, 0);
        assert_eq!(set, BTreeSet::from([good.key.clone()]), "{alarms:?}");
        let about = |k: &str| alarms.iter().any(|a| a.subject == format!("log {k}"));
        assert!(about(&mismatched.key), "{alarms:?}");
        assert!(about(&unlisted.key), "{alarms:?}");
        assert!(
            alarms.iter().any(|a| a.subject.starts_with("digest ")),
            "{alarms:?}"
        );
        // check() is check_verified's alarms.
        assert_eq!(
            check(&c.files, &delivered, &c.keys(), T0 + 2 * H, 0),
            alarms
        );
    }
}
