//! Verifying one downloaded ledger stream (FORMATS §49.1–49.3, §49.8; pb-ledger verify/verify.go
//! `VerifyStream`). Input: every record of the stream from seq 1, as pb-ledger's read API serves
//! them (`GET /ledger/streams/{stream}/records`), and the stream's tag key.
//!
//! Checks, in order, per record: dense seq from 1; the event re-canonicalised (strict JCS) and,
//! when served, equal to `event_jcs_b64u`; `event.stream` is this stream; `prev` is the previous
//! record's leaf (zero for seq 1); c / tag / leaf recomputed and equal to the served tag and leaf;
//! record 1 is the version-1 tag-key commitment and later commitments carry consecutive versions
//! (pb-ledger checkTagKey); `box.record` events sit in the stream their record names, carry a
//! non-zero `box_pcr0`, and have an envelope derived from the record (occurred_at, event_id,
//! record_hash; §49.5 b, c). The box signature and PCR0 pin (§49.5 d) are checked by the caller
//! against pins from verified attestations. Inclusion in an epoch is checked separately (`epoch`).

use base64::Engine;
use serde::Deserialize;
use serde_json::value::RawValue;

use super::core::{commitment, leaf, parse_hash, tag, tag_key_commitment, Profile, H};
use super::jcs;

/// One record as the read API serves it (pb-ledger verify.Record). Unknown fields are refused.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedRecord {
    pub event: Box<RawValue>,
    /// The exact JCS bytes of the event, base64url without padding (FORMATS §49 P1, required).
    #[serde(default)]
    pub event_jcs_b64u: Option<String>,
    pub seq: u64,
    pub prev: String,
    /// Standard base64 with padding (frozen, §49 P2).
    pub salt: String,
    pub tag: String,
    pub leaf: String,
    #[serde(default)]
    pub epoch: Option<u64>,
    #[serde(default)]
    pub index: u64,
    #[serde(default)]
    pub proof: Option<Vec<String>>,
    /// The read API's anchor block (chain id, transaction, roots). Never trusted: epoch facts come
    /// only from signed roots (and, once wired, the chain reader).
    #[serde(default)]
    pub anchor: Option<Box<RawValue>>,
}

/// One page of `GET /ledger/streams/{stream}/records`: exactly `{stream, head, records}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamPage {
    pub stream: String,
    pub head: u64,
    pub records: Vec<ServedRecord>,
}

/// What a verified record contributes to inclusion checks.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedRecord {
    pub seq: u64,
    pub tag: H,
    pub leaf: H,
    pub epoch: Option<u64>,
    pub index: u64,
    pub proof: Option<Vec<H>>,
}

#[derive(Debug, PartialEq, thiserror::Error)]
pub enum StreamError {
    #[error("seq {got} where {want} was expected (gap, duplicate or wrong order)")]
    Seq { want: u64, got: u64 },
    #[error("seq {0}: event is not strict I-JSON: {1}")]
    Event(u64, jcs::JcsError),
    #[error("seq {0}: served event bytes differ from event_jcs_b64u")]
    EventBytes(u64),
    #[error("seq {0}: event.stream is not this stream")]
    WrongStream(u64),
    #[error("seq {0}: malformed field {1}")]
    Field(u64, &'static str),
    #[error("seq {0}: prev is not the previous record's leaf")]
    Prev(u64),
    #[error("seq {0}: tag does not match the tag key")]
    Tag(u64),
    #[error("seq {0}: leaf does not match the commitment")]
    Leaf(u64),
    #[error("record 1 is not a valid tag-key commitment for this stream and key")]
    TagKeyCommitment,
    #[error("seq {0}: box record filed under a stream it does not name")]
    BoxPlacement(u64),
    #[error("seq {0}: box record with a missing or all-zero box_pcr0")]
    BoxPcr0(u64),
    #[error("the tag key is not 32 bytes")]
    TagKeyLength,
    #[error("the served head ({head}) is beyond the last record served ({last})")]
    Truncated { head: u64, last: u64 },
    #[error(
        "seq {0}: event_jcs_b64u missing (FORMATS §49.1: the exact stored bytes are required)"
    )]
    EventBytesMissing(u64),
    #[error("seq {0}: anchored after a pending record")]
    AnchoredAfterPending(u64),
    #[error("seq {seq}: epoch {epoch} is before the previous record's epoch {prev}")]
    EpochOrder { seq: u64, epoch: u64, prev: u64 },
    #[error("seq {0}: malformed tag-key commitment (payload must be exactly {{c: 64 lowercase hex, key_version >= 1}})")]
    TagKeyMalformed(u64),
    #[error("seq {seq}: tag-key commitment for key version {got} where version {want} is next")]
    TagKeyVersion { seq: u64, got: u64, want: u64 },
    #[error("seq {0}: box record envelope: {1}")]
    BoxEnvelope(u64, &'static str),
    #[error("seq {0}: a box record already in this stream (same record, or same boot_id and seq)")]
    BoxReplay(u64),
}

/// FORMATS §49.5 (b), (c), and the payload pb-ledger builds (service/boxingest.go): the envelope of
/// a box record must be derived from the record itself, so the ledger cannot re-date or re-label it.
/// `payload` is exactly `{record, record_hash}` with record_hash = SHA-256 of the canonical record;
/// `occurred_at` = the record's `at`; `event_id` = pb-ledger's box event id for this stream.
///
/// The record must parse as a pb-formats `BoxRecord` whose canonical bytes are exactly the
/// served record's JCS: there is one encoding of a signed record (no dropped `null`s or other
/// re-encodings under a new hash). Returns its identity for replay checks.
fn check_box_envelope(
    stream: &str,
    seq: u64,
    ev: &serde_json::Value,
) -> Result<BoxIdentity, StreamError> {
    use super::boxevent::{box_event_id, format_time_ms, record_hash_hex};
    let bad = |what| Err(StreamError::BoxEnvelope(seq, what));
    let Some(payload) = ev.get("payload").and_then(|p| p.as_object()) else {
        return bad("payload is not an object");
    };
    if payload.len() != 2 {
        return bad("payload must be exactly {record, record_hash}");
    }
    let (Some(rec), Some(served_hash)) = (
        payload.get("record"),
        payload.get("record_hash").and_then(|h| h.as_str()),
    ) else {
        return bad("payload must be exactly {record, record_hash}");
    };
    // The event was already strict-JCS checked, so the record re-canonicalises without error.
    let Ok(canonical) = jcs::canonicalize(&serde_json::to_vec(rec).unwrap_or_default()) else {
        return bad("record is not strict I-JSON");
    };
    let hash = record_hash_hex(&canonical);
    if served_hash != hash {
        return bad("record_hash is not the SHA-256 of the record");
    }
    let Ok(parsed) =
        pb_formats::canonical::from_slice_checked::<pb_formats::record::BoxRecord>(&canonical)
    else {
        return bad("record is not a valid BoxRecord");
    };
    if pb_formats::canonical::canonical_bytes(&parsed)
        .ok()
        .as_deref()
        != Some(&canonical[..])
    {
        return bad("record is not the canonical encoding of its BoxRecord");
    }
    // FORMATS §71.139: a failing key check names its class by the shared rule only (never
    // exchange text, which could echo key material).
    if let pb_formats::record::RecordBody::KeyCheckFailing { class, .. } = &parsed.body {
        if !pb_formats::record::key_check_class_ok(class) {
            return bad("key_check_failing class is not unavailable, internal or rejected:<code>");
        }
    }
    // pb-ledger's actor for a box record: the service, keyed by the record key.
    let actor = serde_json::json!({"kind": "service", "key_id": parsed.record_key_id.0});
    if ev.get("actor") != Some(&actor) {
        return bad("actor is not the record's key");
    }
    let Some(at) = rec.get("at").and_then(|a| a.as_i64()) else {
        return bad("record has no integer at");
    };
    // (b) occurred_at must equal record.at.
    let occurred = ev.get("occurred_at").and_then(|o| o.as_str());
    if occurred.is_none() || occurred != format_time_ms(at).as_deref() {
        return bad("occurred_at is not the record's at (§49.5 b)");
    }
    // (c) event_id is pb-ledger's box event id of this record in this stream.
    let id = ev.get("event_id").and_then(|i| i.as_str());
    if id != Some(box_event_id(at as u64, stream, &hash).as_str()) {
        return bad("event_id is not derived from the record and stream (§49.5 c)");
    }
    Ok(BoxIdentity {
        hash,
        boot: (parsed.boot_id.0, parsed.seq),
    })
}

/// What makes a box record unique within a stream: its hash, and its (boot_id, seq).
pub struct BoxIdentity {
    hash: String,
    boot: (String, u64),
}

fn b64u(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()
}

fn b64std(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

/// §49.8(a), (d): a `box.record` must be in `tenant:<t>` with record.tenant = t, `identity:<i>` with
/// record.identity = i, or `box` with both null; and carry a well-formed non-zero box_pcr0.
fn check_box_record(
    stream: &str,
    seq: u64,
    ev: &serde_json::Value,
) -> Result<Option<BoxIdentity>, StreamError> {
    if ev.get("type").and_then(|t| t.as_str()) != Some("box.record") {
        return Ok(None);
    }
    let rec = &ev["payload"]["record"];
    // Like pb-ledger's optHash: absent or null, or exactly 64 lowercase hex; anything else (an
    // array, a number, uppercase) is malformed and can never count as "names no stream".
    let opt_hash = |k: &str| -> Result<Option<String>, StreamError> {
        match rec.get(k) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(s)) if is_lower_hex(s, 64) => Ok(Some(s.clone())),
            Some(_) => Err(StreamError::BoxPlacement(seq)),
        }
    };
    let (tenant, identity) = (opt_hash("tenant")?, opt_hash("identity")?);
    let placed = match stream.split_once(':') {
        Some(("tenant", t)) => tenant.as_deref() == Some(t),
        Some(("identity", i)) => identity.as_deref() == Some(i),
        None if stream == "box" => tenant.is_none() && identity.is_none(),
        _ => false,
    };
    if !placed {
        return Err(StreamError::BoxPlacement(seq));
    }
    let pcr0 = rec
        .get("box_pcr0")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if !is_lower_hex(pcr0, 96) || pcr0.bytes().all(|b| b == b'0') {
        return Err(StreamError::BoxPcr0(seq));
    }
    check_box_envelope(stream, seq, ev).map(Some)
}

/// A `ledger.tag_key_committed` record's payload: exactly `{"c": <64 lowercase hex>,
/// "key_version": >= 1}` (pb-ledger verify/tagcommit.go `ParseTagKeyCommit`). `None` for other
/// event types.
fn parse_commitment(
    seq: u64,
    ev: &serde_json::Value,
) -> Result<Option<(String, u64)>, StreamError> {
    if ev.get("type").and_then(|t| t.as_str()) != Some("ledger.tag_key_committed") {
        return Ok(None);
    }
    let bad = Err(StreamError::TagKeyMalformed(seq));
    let Some(payload) = ev.get("payload").and_then(|p| p.as_object()) else {
        return bad;
    };
    let c = payload
        .get("c")
        .and_then(|c| c.as_str())
        .unwrap_or_default();
    let version = payload
        .get("key_version")
        .and_then(|k| k.as_u64())
        .unwrap_or(0);
    if payload.len() != 2 || !is_lower_hex(c, 64) || version < 1 {
        return bad;
    }
    Ok(Some((c.to_string(), version)))
}

/// Verifies a whole stream from seq 1. `records` are all pages' records in order.
pub fn verify_stream(
    p: &Profile,
    stream: &str,
    tag_key: &[u8],
    head: u64,
    records: &[ServedRecord],
) -> Result<Vec<VerifiedRecord>, StreamError> {
    if tag_key.len() != 32 {
        return Err(StreamError::TagKeyLength);
    }
    let mut out = Vec::with_capacity(records.len());
    let mut prev: H = [0; 32];
    let mut commitments = 0u64;
    let mut box_hashes = std::collections::HashSet::new();
    let mut box_boots = std::collections::HashSet::new();
    for (i, r) in records.iter().enumerate() {
        let want = i as u64 + 1;
        if r.seq != want {
            return Err(StreamError::Seq { want, got: r.seq });
        }
        let seq = r.seq;
        let event_jcs =
            jcs::canonicalize(r.event.get().as_bytes()).map_err(|e| StreamError::Event(seq, e))?;
        match &r.event_jcs_b64u {
            Some(b) => {
                if b64u(b).as_deref() != Some(event_jcs.as_slice()) {
                    return Err(StreamError::EventBytes(seq));
                }
            }
            // §49.1 requires the field; pb-ledger's pre-§49 server may still omit it.
            None if matches!(p, Profile::V49) => return Err(StreamError::EventBytesMissing(seq)),
            None => {}
        }
        // Epochs only grow along the stream, and nothing is anchored after a pending record.
        if let Some(last) = out.last() {
            let last: &VerifiedRecord = last;
            match (last.epoch, r.epoch) {
                (None, Some(_)) => return Err(StreamError::AnchoredAfterPending(seq)),
                (Some(prev), Some(epoch)) if epoch < prev => {
                    return Err(StreamError::EpochOrder { seq, epoch, prev })
                }
                _ => {}
            }
        }
        let ev: serde_json::Value =
            serde_json::from_slice(&event_jcs).map_err(|_| StreamError::Field(seq, "event"))?;
        if ev.get("stream").and_then(|s| s.as_str()) != Some(stream) {
            return Err(StreamError::WrongStream(seq));
        }
        let served_prev = parse_hash(&r.prev).ok_or(StreamError::Field(seq, "prev"))?;
        if served_prev != prev {
            return Err(StreamError::Prev(seq));
        }
        let salt = b64std(&r.salt)
            .filter(|s| s.len() == 32)
            .ok_or(StreamError::Field(seq, "salt"))?;
        let c = commitment(&salt, &event_jcs, seq, &prev);
        let t = tag(tag_key, seq);
        if parse_hash(&r.tag) != Some(t) {
            return Err(StreamError::Tag(seq));
        }
        let l = leaf(p, &t, &c);
        if parse_hash(&r.leaf) != Some(l) {
            return Err(StreamError::Leaf(seq));
        }
        // pb-ledger checkTagKey: record 1 is the version-1 commitment of the served tag key; every
        // later commitment (a rotation) carries the next version, so none repeats or skips.
        match parse_commitment(seq, &ev)? {
            Some((c, version)) => {
                let want = commitments + 1;
                if version != want {
                    return Err(StreamError::TagKeyVersion {
                        seq,
                        got: version,
                        want,
                    });
                }
                if seq == 1 && c != hex::encode(tag_key_commitment(p, stream, tag_key)) {
                    return Err(StreamError::TagKeyCommitment);
                }
                commitments += 1;
            }
            None if seq == 1 => return Err(StreamError::TagKeyCommitment),
            None => {}
        }
        // A box record appears once per stream: by hash, and by (boot_id, seq).
        if let Some(id) = check_box_record(stream, seq, &ev)? {
            if !box_hashes.insert(id.hash) || !box_boots.insert(id.boot) {
                return Err(StreamError::BoxReplay(seq));
            }
        }
        let proof = match &r.proof {
            Some(v) => Some(
                v.iter()
                    .map(|x| parse_hash(x))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(StreamError::Field(seq, "proof"))?,
            ),
            None => None,
        };
        out.push(VerifiedRecord {
            seq,
            tag: t,
            leaf: l,
            epoch: r.epoch,
            index: r.index,
            proof,
        });
        prev = l;
    }
    let last = records.len() as u64;
    if head > last {
        return Err(StreamError::Truncated { head, last });
    }
    Ok(out)
}

fn is_lower_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
