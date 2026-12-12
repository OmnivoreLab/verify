//! The box's signature on the chain objects it writes (FORMATS §29), and record-key pins (§16).
//!
//! `IdentityRecordFile`, `KeyRecordFile` and `RuleBookFile` carry `box_signature`: ML-DSA-65 by the
//! box's record key over `"caphub-box-file-v1\n"` ‖ canonical bytes of the file with
//! `box_signature` = null. The key must be pinned, and a pin is made ONLY from a verified
//! attestation document whose PCR0 the release log activated. A file then counts only if its S3
//! LastModified is earlier than the S3 stored time of that version's first unreversed
//! BoxVersion off_switch (§34.3): switching a version off does not invalidate what it wrote before.

use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65};
use pb_formats::attestation::AttestationResponse;
use pb_formats::canonical::canonical_bytes;
use pb_formats::common::{B64u, Hash32, FORMAT_VERSION};
use pb_formats::identity::IdentityRecordFile;
use pb_formats::keys::KeyRecordFile;
use pb_formats::record::{BoxFileSignature, PinnedRecordKey, BOX_FILE_SIGNING_PREFIX};
use pb_formats::rulebook::RuleBookFile;
use pb_releaselog::LogReport;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::attestation::{verify_document, AttestRefusal, CheckTime, ML_DSA_65_PUBLIC_KEY_LEN};

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum BoxFileError {
    #[error("not a valid {0} file: {1}")]
    Parse(&'static str, String),
    #[error("the file carries no box_signature")]
    Unsigned,
    #[error("record key {0} is not pinned from a verified attestation")]
    NotPinned(String),
    #[error("box signature does not verify")]
    BadSignature,
    #[error(
        "box version {0} was not activated and switched on when this file was stored (FORMATS §69.8)"
    )]
    NotActiveWhenStored(String),
    #[error("pin: {0}")]
    Pin(String),
    #[error("pin: attestation: {0}")]
    Attestation(AttestRefusal),
}

/// The three file kinds the box signs.
pub trait BoxSigned: Serialize + DeserializeOwned {
    const KIND: &'static str;
    fn box_signature(&self) -> Option<&BoxFileSignature>;
    fn clear_box_signature(&mut self);
}

macro_rules! box_signed {
    ($t:ty, $kind:literal) => {
        impl BoxSigned for $t {
            const KIND: &'static str = $kind;
            fn box_signature(&self) -> Option<&BoxFileSignature> {
                self.box_signature.as_ref()
            }
            fn clear_box_signature(&mut self) {
                self.box_signature = None;
            }
        }
    };
}
box_signed!(IdentityRecordFile, "identity");
box_signed!(KeyRecordFile, "key");
box_signed!(RuleBookFile, "rule-book");

/// The exact bytes the box signs for `file`.
pub fn box_signing_bytes<T: BoxSigned + Clone>(file: &T) -> Result<Vec<u8>, BoxFileError> {
    let mut unsigned = file.clone();
    unsigned.clear_box_signature();
    let body =
        canonical_bytes(&unsigned).map_err(|e| BoxFileError::Parse(T::KIND, e.to_string()))?;
    Ok([BOX_FILE_SIGNING_PREFIX, &body].concat())
}

/// Parses a stored file (contract types refuse unknown fields) and checks its box signature
/// against `pins`. Returns the pin that signed it.
pub fn verify_box_file<'p, T: BoxSigned + Clone>(
    bytes: &[u8],
    pins: &'p [PinnedRecordKey],
) -> Result<(T, &'p PinnedRecordKey), BoxFileError> {
    let file: T = pb_formats::canonical::from_slice_checked(bytes)
        .map_err(|e| BoxFileError::Parse(T::KIND, crate::cli::clean(e)))?;
    // Stored files are exact canonical JSON, as the box requires of what it reads (§13.13).
    if canonical_bytes(&file).ok().as_deref() != Some(bytes) {
        return Err(BoxFileError::Parse(T::KIND, "not in canonical form".into()));
    }
    let sig = file.box_signature().ok_or(BoxFileError::Unsigned)?;
    let pin = pins
        .iter()
        .find(|p| p.record_key_id == sig.record_key_id)
        .ok_or_else(|| BoxFileError::NotPinned(crate::cli::clean(&sig.record_key_id.0)))?;
    let pk = pin
        .record_public_key
        .decode()
        .map_err(|_| BoxFileError::BadSignature)?;
    let s = sig.sig.decode().map_err(|_| BoxFileError::BadSignature)?;
    let msg = box_signing_bytes(&file)?;
    UnparsedPublicKey::new(&ML_DSA_65, &pk)
        .verify(&msg, &s)
        .map_err(|_| BoxFileError::BadSignature)?;
    Ok((file, pin))
}

/// Makes a pin from a stored attestation (FORMATS §10, §16, §25.2): the document is re-verified at
/// its own signed timestamp against `roots`; `user_data` binds
/// SHA-256(record_public_key); and its PCR0 must be activated in the verified release log. Whether a
/// given file still counts after an off switch is decided per file (§34.3, `verify_stored_box_file`).
pub fn pin_from_attestation(
    resp: &AttestationResponse,
    roots: &[Vec<u8>],
    log: &LogReport,
) -> Result<PinnedRecordKey, BoxFileError> {
    if resp.v != FORMAT_VERSION {
        return Err(BoxFileError::Attestation(AttestRefusal::Version(resp.v)));
    }
    let doc_bytes = resp
        .document
        .decode()
        .map_err(|_| BoxFileError::Pin("document is not base64url".into()))?;
    let doc = verify_document(&doc_bytes, roots, CheckTime::DocumentTimestamp)
        .map_err(BoxFileError::Attestation)?;
    let ud = doc
        .user_data
        .as_deref()
        .filter(|u| u.len() == 64)
        .ok_or(BoxFileError::Attestation(AttestRefusal::UserDataLen))?;
    let rk = Hash32(hex::encode(&ud[32..]));
    let pk = resp
        .record_public_key
        .decode()
        .map_err(|_| BoxFileError::Attestation(AttestRefusal::RecordKey))?;
    if pk.len() != ML_DSA_65_PUBLIC_KEY_LEN || Hash32::of(&pk) != rk || resp.record_key_id != rk {
        return Err(BoxFileError::Attestation(AttestRefusal::RecordKey));
    }
    let pcr0 = hex::encode(doc.pcrs[&0]);
    if !log.activations.iter().any(|a| a.pcr0 == pcr0) {
        return Err(BoxFileError::Pin(format!(
            "PCR0 {pcr0} is not activated in the release log"
        )));
    }
    Ok(PinnedRecordKey {
        pcr0,
        record_key_id: rk,
        record_public_key: B64u::encode(&pk),
        attestation_sha256: Hash32::of(&doc_bytes),
        pinned_at: doc.timestamp_ms as i64,
    })
}

/// Makes a pin from a ledger-kept `RecordSigner` (FORMATS §71.36: the pin of an earlier boot with
/// the attestation it was pinned from), checked exactly like `pin_from_attestation`: the document
/// is re-verified at its own signed timestamp against `roots`; its `user_data` binds
/// SHA-256(record_public_key) = `record_key_id`; SHA-256(document) = `attestation_sha256`; the
/// PCR0 is the document's own and activated in the verified release log. Every field of the
/// returned pin comes from the verified document or the key itself, never from the relayed
/// `pinned` values, so whoever relays the signer cannot change what is pinned.
pub fn pin_from_signer(
    s: &pb_formats::api::RecordSigner,
    roots: &[Vec<u8>],
    log: &LogReport,
) -> Result<PinnedRecordKey, BoxFileError> {
    let doc_bytes = s
        .attestation_document
        .decode()
        .map_err(|_| BoxFileError::Pin("document is not base64url".into()))?;
    let doc = verify_document(&doc_bytes, roots, CheckTime::DocumentTimestamp)
        .map_err(BoxFileError::Attestation)?;
    let ud = doc
        .user_data
        .as_deref()
        .filter(|u| u.len() == 64)
        .ok_or(BoxFileError::Attestation(AttestRefusal::UserDataLen))?;
    let rk = Hash32(hex::encode(&ud[32..]));
    let pk = s
        .pinned
        .record_public_key
        .decode()
        .map_err(|_| BoxFileError::Attestation(AttestRefusal::RecordKey))?;
    if pk.len() != ML_DSA_65_PUBLIC_KEY_LEN || Hash32::of(&pk) != rk || s.pinned.record_key_id != rk
    {
        return Err(BoxFileError::Attestation(AttestRefusal::RecordKey));
    }
    let doc_sha = Hash32::of(&doc_bytes);
    if s.pinned.attestation_sha256 != doc_sha {
        return Err(BoxFileError::Pin(
            "attestation_sha256 is not the document's SHA-256".into(),
        ));
    }
    let pcr0 = hex::encode(doc.pcrs[&0]);
    if s.pinned.pcr0 != pcr0 {
        return Err(BoxFileError::Pin(format!(
            "pinned pcr0 {} is not the document's {pcr0}",
            s.pinned.pcr0
        )));
    }
    if !log.activations.iter().any(|a| a.pcr0 == pcr0) {
        return Err(BoxFileError::Pin(format!(
            "PCR0 {pcr0} is not activated in the release log"
        )));
    }
    Ok(PinnedRecordKey {
        pcr0,
        record_key_id: rk,
        record_public_key: B64u::encode(&pk),
        attestation_sha256: doc_sha,
        pinned_at: doc.timestamp_ms as i64,
    })
}

/// FORMATS §29 + §34.3: the box signature verifies with a pinned key, and the signing box version
/// had not been switched off when the file was stored (`file_stored_at` = the file's S3
/// LastModified; the off time is the S3 stored time of the effective off_switch).
pub fn verify_stored_box_file<'p, T: BoxSigned + Clone>(
    bytes: &[u8],
    pins: &'p [PinnedRecordKey],
    log: &LogReport,
    file_stored_at: pb_formats::common::UnixMillis,
) -> Result<(T, &'p PinnedRecordKey), BoxFileError> {
    let (file, pin) = verify_box_file::<T>(bytes, pins)?;
    if !log.box_file_counts(&pin.pcr0, file_stored_at) {
        return Err(BoxFileError::NotActiveWhenStored(pin.pcr0.clone()));
    }
    Ok((file, pin))
}

/// FORMATS §49.5 (d) and pb-ledger boxrecord.Verify: a box record carries a non-zero `box_pcr0`
/// equal to the PCR0 its record key was pinned with (from a verified attestation of an activated
/// box version), and its ML-DSA-65 signature over `BoxRecord::signing_bytes` verifies with that key.
pub fn verify_box_record<'p>(
    rec: &pb_formats::record::BoxRecord,
    pins: &'p [PinnedRecordKey],
) -> Result<&'p PinnedRecordKey, BoxFileError> {
    if rec.box_pcr0.bytes().all(|b| b == b'0') {
        return Err(BoxFileError::Pin("box_pcr0 is all zeros".into()));
    }
    let pin = pins
        .iter()
        .find(|p| p.record_key_id == rec.record_key_id)
        .ok_or_else(|| BoxFileError::NotPinned(crate::cli::clean(&rec.record_key_id.0)))?;
    if pin.pcr0 != rec.box_pcr0 {
        return Err(BoxFileError::Pin(format!(
            "box_pcr0 {} differs from the attested PCR0 {}",
            crate::cli::clean(&rec.box_pcr0),
            pin.pcr0
        )));
    }
    let pk = pin
        .record_public_key
        .decode()
        .map_err(|_| BoxFileError::NotPinned(pin.record_key_id.0.clone()))?;
    if pk.len() != ML_DSA_65_PUBLIC_KEY_LEN || Hash32::of(&pk) != rec.record_key_id {
        return Err(BoxFileError::NotPinned(pin.record_key_id.0.clone()));
    }
    let msg = rec
        .signing_bytes()
        .map_err(|e| BoxFileError::Parse("box record", e.to_string()))?;
    let sig = rec.sig.decode().map_err(|_| BoxFileError::BadSignature)?;
    UnparsedPublicKey::new(&ML_DSA_65, &pk)
        .verify(&msg, &sig)
        .map_err(|_| BoxFileError::BadSignature)?;
    Ok(pin)
}
