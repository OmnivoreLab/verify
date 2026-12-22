//! archived box attestations, `attestations/<pcr0>.json` in the release-log bucket
//! (public-read, create-only). The writer wraps the exact COSE_Sign1 document a box served (or
//! pb-ledger stored) and refuses to produce anything the verify side would not accept: the
//! finished file is run through `caphub_verify::cert::archived_tls_spki` against the verified log
//! before it is written or uploaded.

use caphub_verify::attestation::{verify_document, CheckTime};
use pb_formats::common::{B64u, Hash32, UnixMillis};
use pb_formats::releaselog::ArchivedAttestation;
use pb_releaselog::LogReport;

/// Largest document accepted (a Nitro attestation document is a few KiB).
pub const MAX_DOCUMENT: usize = 64 * 1024;

/// A finished, self-checked archive object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archived {
    /// `attestations/<pcr0>.json`.
    pub key: String,
    /// Canonical JSON bytes of the `ArchivedAttestation`.
    pub bytes: Vec<u8>,
    pub pcr0: String,
    /// The TLS SPKI SHA-256 the document binds (user_data[0..32]).
    pub tls_spki: Hash32,
}

fn printable(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// Wraps `document` as the archive of its PCR0's activation `activation_seq` in `log`. `roots` is
/// the AWS Nitro root only. Refused unless the document verifies at its own timestamp, its PCR0
/// was activated at exactly `activation_seq`, the TLS SPKI equals `expect_spki` when given, and
/// the finished file passes the verify side's own check.
pub fn archive(
    document: &[u8],
    activation_seq: u64,
    log: &LogReport,
    roots: &[Vec<u8>],
    expect_spki: Option<&Hash32>,
    captured_at: UnixMillis,
    captured_by: &str,
) -> Result<Archived, String> {
    if document.is_empty() || document.len() > MAX_DOCUMENT {
        return Err(format!("document must be 1..={MAX_DOCUMENT} bytes"));
    }
    if !printable(captured_by) {
        return Err("captured_by must be 1-64 printable ASCII characters".into());
    }
    let d = verify_document(document, roots, CheckTime::DocumentTimestamp)
        .map_err(|e| format!("document: {e}"))?;
    let pcr0 = d
        .pcrs
        .get(&0)
        .map(hex::encode)
        .ok_or("document has no PCR0")?;
    let a = ArchivedAttestation {
        v: 1,
        log_id: log.log_id.clone(),
        pcr0: pcr0.clone(),
        activation_seq,
        document: B64u::encode(document),
        document_sha256: Hash32::of(document),
        captured_at,
        captured_by: captured_by.to_owned(),
    };
    let bytes = pb_formats::canonical::canonical_bytes(&a).map_err(|e| e.to_string())?;
    // The verify side's own check, on the exact bytes that would be stored.
    let tls_spki = caphub_verify::cert::archived_tls_spki(&bytes, &pcr0, roots, log)?;
    if let Some(want) = expect_spki {
        if &tls_spki != want {
            return Err(format!(
                "the document binds TLS SPKI {}, not the expected {}",
                tls_spki.0, want.0
            ));
        }
    }
    Ok(Archived {
        key: format!("attestations/{pcr0}.json"),
        bytes,
        pcr0,
        tls_spki,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_formats::releaselog::Pcrs;
    use pb_releaselog::Activation;

    /// cli-verify's real archive of box 79b3bef4… (activation seq 15, TLS SPKI fcc23be2…).
    const A79: &[u8] =
        include_bytes!("../../caphub-verify/tests/vectors/archive/79b3bef4.archived.json");
    const P79: &str = "79b3bef4a175ad31fd3f2a0611f438f68dd57cdf1b4780d485eee95132eeca50296a6bdf7cf797607e20b792bbda7b90";
    const KEY_79: &str = "fcc23be2f84417269e720cd13f70f78f3b0e4c57616a1724ef311095f08a07db";
    const LOG_ID: &str = "04510b1226723a6d924826db20cc6d5c209f6f01265bec62c9efb6f53b7dc642";

    fn fixture() -> ArchivedAttestation {
        pb_formats::canonical::from_slice_checked(A79).unwrap()
    }

    fn doc() -> Vec<u8> {
        fixture().document.decode().unwrap()
    }

    fn log(activated: &[(&str, u64)]) -> LogReport {
        LogReport {
            log_id: Hash32(LOG_ID.into()),
            head_seq: 16,
            head_hash: Hash32::of(b"h"),
            keys_read: 16,
            key_set_version: 1,
            activations: activated
                .iter()
                .map(|(p, seq)| Activation {
                    seq: *seq,
                    release_seq: 1,
                    pcr0: p.to_string(),
                    pcrs: Pcrs {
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
            box_versions_off: Default::default(),
            box_version_periods: Default::default(),
            releases: Default::default(),
            dev_passed: vec![],
            dev_runner_since: None,
            last_off_all: None,
            last_off_box_version: Default::default(),
        }
    }

    fn roots() -> Vec<Vec<u8>> {
        vec![caphub_verify::attestation::aws_nitro_root_der().unwrap()]
    }

    fn run(seq: u64, l: &LogReport, spki: Option<&Hash32>) -> Result<Archived, String> {
        let f = fixture();
        archive(
            &doc(),
            seq,
            l,
            &roots(),
            spki,
            f.captured_at,
            &f.captured_by,
        )
    }

    // the writer's file is exactly what verify reads (byte-identical to the real
    // archive verify's tests use), at attestations/<pcr0>.json, binding the document's TLS SPKI.
    #[test]
    fn formats_71_95_writes_the_file_verify_accepts() {
        let a = run(15, &log(&[(P79, 15)]), Some(&Hash32(KEY_79.into()))).unwrap();
        assert_eq!(a.bytes, A79);
        assert_eq!(a.key, format!("attestations/{P79}.json"));
        assert_eq!(a.tls_spki.0, KEY_79);
    }

    #[test]
    fn formats_71_95_refuses_what_verify_would_refuse() {
        // Not an Activation of that pcr0 at that seq; not activated at all; another log.
        assert!(run(16, &log(&[(P79, 15)]), None).is_err());
        assert!(run(15, &log(&[]), None).is_err());
        let mut other = log(&[(P79, 15)]);
        other.log_id = Hash32::of(b"another log");
        // The file takes the log's id, so the check passes for that log: the id is always the
        // verified log's own, never an input.
        assert_eq!(run(15, &other, None).unwrap().pcr0, P79);
        // A different TLS key than expected.
        let e = run(15, &log(&[(P79, 15)]), Some(&Hash32::of(b"x"))).unwrap_err();
        assert!(e.contains("not the expected"), "{e}");
    }

    #[test]
    fn formats_71_95_refuses_a_tampered_or_foreign_document() {
        let l = log(&[(P79, 15)]);
        let mut d = doc();
        let n = d.len();
        d[n - 5] ^= 1;
        assert!(archive(&d, 15, &l, &roots(), None, 0, "backfill").is_err());
        assert!(archive(b"not cose", 15, &l, &roots(), None, 0, "backfill").is_err());
        assert!(archive(&[], 15, &l, &roots(), None, 0, "backfill").is_err());
        // Only the AWS Nitro root: any other root set verifies nothing.
        assert!(archive(&doc(), 15, &l, &[b"junk".to_vec()], None, 0, "backfill").is_err());
    }

    #[test]
    fn formats_71_95_captured_by_is_short_printable_ascii() {
        let l = log(&[(P79, 15)]);
        for bad in ["", "backfill \u{a7}19.5", "a\nb", &"x".repeat(65)] {
            assert!(
                archive(&doc(), 15, &l, &roots(), None, 0, bad).is_err(),
                "{bad:?}"
            );
        }
    }
}
