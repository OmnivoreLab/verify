//! The attestation root, ONLY from the signed box config.
//!
//! A verifier never takes a root from a flag or the environment. It takes `--box-config <file>`,
//! requires sha256(file) == `body.box_config_sha256` of an ACTIVATED box release in the
//! trust-root-verified release log, and reads `attestation: {root_pem}` from it.
//! - A config named by its release's signed box_config_sha256 must pass pb-releaselog's shared rule (the one the
//!   release tool runs) and this crate's own Amazon Root CA 1-4 pin; the shared rule refuses a
//!   non-AWS attestation root unless the log's trust root is the dev-only root.
//! - A config of an earlier release without it (only the watcher meets one, via the pin table): no `attestation` -> the
//!   built-in AWS Nitro root; a non-AWS `root_pem` only under the dev-only root.
//! - A run under a non-AWS root says so: "attestation root: <sha>, NOT AWS (dev-only log)".
//!
//! The same code runs everywhere; the log's trust root decides (the same code in every build).

use pb_formats::common::Hash32;
use pb_releaselog::LogReport;

use crate::attestation::{aws_nitro_root_der, pem_to_der, AWS_NITRO_ROOT_G1_SHA256};

/// The root a run pins box attestations against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationRoot {
    /// DER of the root certificate.
    pub der: Vec<u8>,
    /// SHA-256 of `der`, 64 lowercase hex.
    pub sha256: Hash32,
    /// True for the built-in AWS Nitro Enclaves root.
    pub aws: bool,
    /// The certificate subject, for the banner (capped, printable).
    pub subject: String,
}

impl AttestationRoot {
    pub fn aws() -> Result<Self, String> {
        let der = aws_nitro_root_der().map_err(|e| e.to_string())?;
        Ok(AttestationRoot {
            subject: subject_of(&der),
            sha256: Hash32(AWS_NITRO_ROOT_G1_SHA256.into()),
            der,
            aws: true,
        })
    }

    /// The line every run with a non-AWS root prints first and last, and in its summary; `None`
    /// for the AWS root.
    pub fn banner(&self) -> Option<String> {
        (!self.aws).then(|| {
            format!(
                "attestation root: {}, NOT AWS (dev-only log); subject {}",
                self.sha256.0, self.subject
            )
        })
    }
}

fn subject_of(der: &[u8]) -> String {
    let s = x509_parser::parse_x509_certificate(der)
        .map(|(_, c)| c.subject().to_string())
        .unwrap_or_default();
    crate::cli::clean(s.chars().take(200).collect::<String>())
}

/// One PEM certificate's DER, parsed as X.509, as an [`AttestationRoot`].
fn root_from_pem(pem: &str) -> Result<AttestationRoot, String> {
    let der = pem_to_der(pem.as_bytes())
        .ok_or("box config: attestation.root_pem is not one PEM certificate")?;
    x509_parser::parse_x509_certificate(&der)
        .map_err(|_| "box config: attestation.root_pem is not a certificate")?;
    let sha256 = Hash32::of(&der);
    Ok(AttestationRoot {
        subject: subject_of(&der),
        aws: sha256.0 == AWS_NITRO_ROOT_G1_SHA256,
        der,
        sha256,
    })
}

/// The attestation root a box config names, under `trust_root` (the log's), or why it is refused.
/// `dev13`: the config is named by its release's signed `box_config_sha256` (every config a
/// verifier binds; the watcher also meets configs of earlier releases without it through the pin table).
pub fn root_from_config(
    cfg: &[u8],
    trust_root: &Hash32,
    dev13: bool,
) -> Result<AttestationRoot, String> {
    // the dev-only log exists only in a dev-log build (pb-releaselog decides; no root here).
    let devonly = pb_releaselog::is_dev_log(trust_root);
    if dev13 {
        // ONE rule, shared with the release tool, then our own compiled Amazon-root pin.
        pb_releaselog::box_config_refusal(trust_root, cfg)
            .map_err(|e| format!("box config refused: {e}"))?;
        crate::awsroots::check_aws_roots(trust_root, cfg)
            .map_err(|e| format!("box config refused: {e}"))?;
    }
    let v: serde_json::Value =
        serde_json::from_slice(cfg).map_err(|_| "box config is not JSON".to_string())?;
    let obj = v.as_object().ok_or("box config is not a JSON object")?;
    let root = match obj.get("attestation") {
        None if !dev13 => AttestationRoot::aws()?,
        None => return Err("box config: attestation is missing".into()),
        Some(a) => {
            let a = a
                .as_object()
                .ok_or("box config: attestation is not an object")?;
            if let Some(k) = a.keys().find(|k| *k != "root_pem") {
                return Err(format!(
                    "box config: attestation has a field other than root_pem: {:?}",
                    crate::cli::clean(k.chars().take(64).collect::<String>())
                ));
            }
            let pem = a
                .get("root_pem")
                .ok_or("box config: attestation.root_pem is missing")?
                .as_str()
                .ok_or("box config: attestation.root_pem is not a string")?;
            root_from_pem(pem)?
        }
    };
    // Permanent negative (also the shared rule's, for release-named configs): off the dev-only log only
    // the AWS Nitro root is valid.
    if !devonly && !root.aws {
        return Err(format!(
            "box config refused: attestation root {} is not the AWS Nitro root, on a log whose trust root {} is not the dev-only root",
            root.sha256.0, trust_root.0
        ));
    }
    Ok(root)
}

/// A box config bound to the activated release that names it.
#[derive(Clone, Debug)]
pub struct BoundConfig {
    /// The activated box release whose `box_config_sha256` is this file's.
    pub release_seq: u64,
    pub config_sha256: Hash32,
    pub root: AttestationRoot,
}

/// `cfg` must be the signed config of an ACTIVATED box release in `rep` (verified under
/// `trust_root`), the newest activation first (a box rolled back to an older activated release
/// binds that release's config); then its attestation root under the same root's rules. Callers
/// must also check the box runs `release_seq`.
pub fn bind_box_config(
    rep: &LogReport,
    trust_root: &Hash32,
    cfg: &[u8],
) -> Result<BoundConfig, String> {
    let sha = Hash32::of(cfg);
    if rep.activations.is_empty() {
        return Err(
            "the release log has no activated box release: no box config can be bound".into(),
        );
    }
    let named = |seq: u64| {
        rep.releases
            .get(&seq)
            .and_then(|r| r.box_config_sha256.as_ref())
    };
    let Some(act) = rep
        .activations
        .iter()
        .rev()
        .find(|a| named(a.release_seq) == Some(&sha))
    else {
        let latest = rep
            .activations
            .last()
            .map(|a| a.release_seq)
            .unwrap_or_default();
        return Err(match named(latest) {
            None => format!(
                "the latest activated release seq {latest} names no box_config_sha256 (an earlier release without it), and no activated release names --box-config sha256 {}",
                sha.0
            ),
            Some(want) => format!(
                "--box-config sha256 {} is not any activated release's box_config_sha256 (the latest, seq {latest}, names {})",
                sha.0, want.0
            ),
        });
    };
    let root = root_from_config(cfg, trust_root, true)?;
    Ok(BoundConfig {
        release_seq: act.release_seq,
        config_sha256: sha,
        root,
    })
}
