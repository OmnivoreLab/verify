//! `caphub verify rebuild` (SPEC "Release flow": signers and anyone rebuild and compare
//! fingerprints). A build manifest (`build-<log>.json`, produced by ci-repro's
//! reproducible EIF build) must match a `release` entry of the verified release log on all seven
//! fields: image, log, commit, trust_root_sha256, input_fingerprint, docker_image_id, pcrs.
//! `tools` is informational. This module never builds anything (ci-repro owns the build).

use std::collections::BTreeMap;

use pb_formats::common::{Hash32, FORMAT_VERSION};
use pb_formats::releaselog::{BuildManifest, EntryBody, LogEntry};
use pb_releaselog::{entry_key, key_number, parse_entry, LogVerifier, Outcome, StoredEntry};

/// The one image `verify rebuild` compares: the box enclave, under the name every reader requires of it.
pub use pb_releaselog::BOX_IMAGE_NAME as BOX_IMAGE;

/// Every applied entry of a release log, by seq, replaying a full listing exactly like
/// `pb_releaselog::verify_log` (which reports only a summary).
pub fn applied_entries(
    entries: &[StoredEntry],
    trust_root: &Hash32,
) -> Result<BTreeMap<u64, LogEntry>, String> {
    let mut by_k: BTreeMap<u64, &StoredEntry> = BTreeMap::new();
    for se in entries {
        if let Some(k) = key_number(&se.key) {
            if by_k.insert(k, se).is_some() {
                return Err(format!("{} listed twice", se.key));
            }
        }
    }
    let mut v = LogVerifier::new(trust_root.clone());
    let mut out = BTreeMap::new();
    for k in 1u64.. {
        let end = StoredEntry {
            key: entry_key(k),
            stored_at: 0,
            versions: 0,
            delete_markers: 0,
            bytes: Err("absent".into()),
            full_object_checksum: true,
        };
        let se = by_k.get(&k).copied().unwrap_or(&end);
        let p = v.push(se).map_err(|e| e.to_string())?;
        match p.outcome {
            Outcome::EndOfLog => break,
            Outcome::Applied => {
                let e = parse_entry(se.bytes.as_ref().map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
                out.insert(e.seq, e);
            }
            Outcome::Ignored => {}
        }
    }
    if v.report().is_none() {
        return Err("entry 1 (the pinned trust root) is missing or invalid".into());
    }
    Ok(out)
}

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// one line per field that does not match; empty = the build
/// reproduces the release. `trust_root` is the 64-hex root the log was verified with: the manifest
/// carries SHA-256 of the trust-root FILE (`<root>\n`).
pub fn compare(
    m: &BuildManifest,
    release: &LogEntry,
    log: &str,
    trust_root: &Hash32,
) -> Vec<String> {
    let mut bad = Vec::new();
    let EntryBody::Release {
        commit,
        images,
        pcrs,
        ..
    } = &release.body
    else {
        return vec![format!("entry {} is not a release", release.seq)];
    };
    if m.v != FORMAT_VERSION {
        bad.push(format!("manifest version {}", m.v));
    }
    if m.image != BOX_IMAGE {
        bad.push(format!(
            "image {:?} is not {BOX_IMAGE}",
            crate::cli::clean(&m.image)
        ));
    }
    if m.log != log {
        bad.push(format!(
            "built for log {:?}, verifying the {log} log",
            crate::cli::clean(&m.log)
        ));
    }
    let root_file = format!("{}\n", trust_root.0);
    if m.trust_root_sha256 != Hash32::of(root_file.as_bytes()) {
        bad.push("trust_root_sha256 is not SHA-256 of this log's trust-root file".into());
    }
    if !is_hex(&m.commit, 40) || m.commit != *commit {
        bad.push(format!(
            "commit {} differs from the release's {}",
            crate::cli::clean(&m.commit),
            crate::cli::clean(commit)
        ));
    }
    match images.iter().find(|i| i.name == BOX_IMAGE) {
        None => bad.push(format!("the release lists no {BOX_IMAGE} image")),
        Some(img) => {
            if m.input_fingerprint != img.inputs_sha256 {
                bad.push("input_fingerprint differs from the release's inputs_sha256".into());
            }
            let ok_form = m
                .docker_image_id
                .strip_prefix("sha256:")
                .is_some_and(|h| is_hex(h, 64));
            if !ok_form {
                bad.push("docker_image_id is not sha256:<64 lowercase hex>".into());
            } else if m.docker_image_id != img.digest {
                bad.push("docker_image_id differs from the release's image digest".into());
            }
        }
    }
    match pcrs {
        None => bad.push("the release carries no PCRs".into()),
        Some(p) => {
            if m.pcrs != *p {
                bad.push("PCR0-2 differ from the release".into());
            }
            if [&m.pcrs.pcr0, &m.pcrs.pcr1, &m.pcrs.pcr2]
                .iter()
                .any(|x| !is_hex(x, 96) || x.bytes().all(|b| b == b'0'))
            {
                bad.push("manifest PCRs malformed or all zero".into());
            }
        }
    }
    bad
}
