//! The ledger envelope of a box record (FORMATS §49.5 (b), (c); pb-ledger service/boxingest.go
//! `BoxEnvelopes`): `occurred_at` is the record's own time, `event_id` is derived from the record,
//! its time and the stream, and `payload` is exactly `{record, record_hash}`. All three are
//! recomputed from the record, so the ledger cannot re-date or re-label a box record.

use aws_lc_rs::hmac;
use sha2::{Digest, Sha256};

/// pb-ledger's public domain key for box-record event ids.
pub const BOX_EVENT_ID_KEY: &[u8] = b"pb-ledger box.record event id v1";

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// pb-ledger `event.FormatTime(time.UnixMilli(ms))`: RFC 3339 in UTC with `Z`, trailing zeros of
/// the fraction dropped (no fraction when whole seconds). `None` outside 1970-01-01..9999-12-31.
pub fn format_time_ms(ms: i64) -> Option<String> {
    if !(0..=253_402_300_799_999).contains(&ms) {
        return None;
    }
    let (secs, frac) = (ms / 1000, ms % 1000);
    let (days, sod) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let mut s = format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    );
    if frac != 0 {
        let f = format!("{frac:03}");
        s.push('.');
        s.push_str(f.trim_end_matches('0'));
    }
    s.push('Z');
    Some(s)
}

/// pb-ledger `event.KeyedULID`: 48 bits of milliseconds, then 80 bits of
/// HMAC-SHA256(key, dedupe_key), as 26 Crockford base32 digits.
pub fn keyed_ulid(key: &[u8], ms: u64, dedupe_key: &[u8]) -> String {
    let mut raw = [0u8; 16];
    raw[0..2].copy_from_slice(&((ms >> 32) as u16).to_be_bytes());
    raw[2..6].copy_from_slice(&(ms as u32).to_be_bytes());
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), dedupe_key);
    raw[6..16].copy_from_slice(&tag.as_ref()[..10]);
    let mut v = u128::from_be_bytes(raw);
    let mut out = [0u8; 26];
    for o in out.iter_mut().rev() {
        *o = CROCKFORD[(v & 31) as usize];
        v >>= 5;
    }
    String::from_utf8(out.to_vec()).expect("ascii")
}

/// pb-ledger `BoxEventID`: the event id of a record's copy in `stream`, from the record's time and
/// the hex SHA-256 of its canonical bytes.
pub fn box_event_id(at_ms: u64, stream: &str, record_hash_hex: &str) -> String {
    let dedupe = [stream.as_bytes(), b"\0", record_hash_hex.as_bytes()].concat();
    keyed_ulid(BOX_EVENT_ID_KEY, at_ms, &dedupe)
}

/// SHA-256 of a record's canonical bytes, lowercase hex.
pub fn record_hash_hex(canonical_record: &[u8]) -> String {
    hex::encode(Sha256::digest(canonical_record))
}
