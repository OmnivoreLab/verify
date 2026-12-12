//! Downloaded-stream verification (FORMATS §49.1–49.3, §49.8) over streams built with the ledger
//! primitives, for both formula profiles (pb-ledger's current Legacy and §49's V49).

use base64::Engine;
use caphub_verify::ledger::boxevent::{box_event_id, format_time_ms};
use caphub_verify::ledger::core::*;
use caphub_verify::ledger::jcs;
use caphub_verify::ledger::stream::{verify_stream, StreamError, StreamPage};
use serde_json::{json, Value};
use sha2::Digest;

const TAG_KEY: [u8; 32] = [7; 32];

fn profiles() -> Vec<Profile> {
    vec![
        Profile::Legacy {
            leaf_domain: b"pb-ledger-leaf".to_vec(),
        },
        Profile::V49,
    ]
}

/// Builds a served page from events (seq 1.. in order) exactly as an honest ledger would.
fn page(p: &Profile, stream: &str, events: &[Value]) -> Value {
    let mut prev = [0u8; 32];
    let mut recs = Vec::new();
    for (i, ev) in events.iter().enumerate() {
        let seq = i as u64 + 1;
        let salt = [seq as u8; 32];
        let ej = jcs::canonicalize(serde_json::to_string(ev).unwrap().as_bytes()).unwrap();
        let c = commitment(&salt, &ej, seq, &prev);
        let t = tag(&TAG_KEY, seq);
        let l = leaf(p, &t, &c);
        recs.push(json!({
            "event": ev,
            "event_jcs_b64u": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&ej),
            "seq": seq,
            "prev": format!("0x{}", hex::encode(prev)),
            "salt": base64::engine::general_purpose::STANDARD.encode(salt),
            "tag": format!("0x{}", hex::encode(t)),
            "leaf": format!("0x{}", hex::encode(l)),
            "index": 0
        }));
        prev = l;
    }
    json!({"stream": stream, "head": events.len(), "records": recs})
}

fn ev(stream: &str, ty: &str, payload: Value) -> Value {
    json!({"v": 1, "event_id": "01K5P7ZJQ1KJ8S7GJNVV7T2X3A", "stream": stream, "type": ty,
           "occurred_at": "2026-12-07T20:00:00.000Z", "recorded_at": "2026-12-07T20:00:00.001Z",
           "actor": {"kind": "service", "key_id": "ledger"}, "source": "executed", "refs": {}, "payload": payload})
}

fn tagkey_event(p: &Profile, stream: &str) -> Value {
    ev(
        stream,
        "ledger.tag_key_committed",
        json!({"c": hex::encode(tag_key_commitment(p, stream, &TAG_KEY)), "key_version": 1}),
    )
}

/// A box record's time (ms; not a whole second, so occurred_at carries a fraction).
const AT: i64 = 1_796_600_000_120;

/// The box.record event pb-ledger writes for `record` in `stream` (FORMATS §49.5 b, c;
/// pb-ledger service/boxingest.go): payload exactly {record, record_hash}, occurred_at = record.at,
/// event_id = the keyed box event id. `record_hash` is computed here with sha2 directly, not with
/// the verifier's helper.
fn box_record_event(stream: &str, record: Value) -> Value {
    let mut e = ev(stream, "box.record", json!({ "record": record }));
    seal(stream, &mut e);
    e
}

/// Recomputes the envelope of a box.record event from its (possibly edited) record, including
/// pb-ledger's actor `{kind: service, key_id: record.record_key_id}` (when the record names one).
fn seal(stream: &str, e: &mut Value) {
    let rec = e["payload"]["record"].clone();
    let canonical = jcs::canonicalize(serde_json::to_string(&rec).unwrap().as_bytes()).unwrap();
    let hash = hex::encode(sha2::Sha256::digest(&canonical));
    let at = rec["at"].as_i64().unwrap();
    e["occurred_at"] = json!(format_time_ms(at).unwrap());
    e["event_id"] = json!(box_event_id(at as u64, stream, &hash));
    e["payload"]["record_hash"] = json!(hash);
    if let Some(k) = rec.get("record_key_id") {
        e["actor"] = json!({"kind": "service", "key_id": k});
    }
}

/// The record key id every box record here names.
const RK: &str = "4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";

/// A well-formed pb-formats `BoxRecord` (a Startup) at boot [3; 16], seq 1, with explicit nulls.
/// Unsigned: `sig` is 3309 filler bytes (verify_stream never checks box signatures).
fn box_rec(tenant: Option<&str>, identity: Option<&str>, pcr0: &str) -> Value {
    let b64u = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    json!({
        "v": 1, "at": AT, "box_pcr0": pcr0, "boot_id": b64u.encode([3u8; 16]), "seq": 1,
        "record_key_id": RK, "tenant": tenant, "identity": identity,
        "body": {"kind": "startup", "pcr0": pcr0, "activation_seq": 4, "prev_boot_id": null,
                 "prev_last_seq": null, "prev_verified": true},
        "sig": b64u.encode([0x11u8; 3309])
    })
}

fn box_event(stream: &str, tenant: Option<&str>, identity: Option<&str>, pcr0: &str) -> Value {
    box_record_event(stream, box_rec(tenant, identity, pcr0))
}

fn verify(p: &Profile, v: &Value) -> Result<usize, StreamError> {
    let pg: StreamPage = serde_json::from_value(v.clone()).unwrap();
    verify_stream(p, &pg.stream, &TAG_KEY, pg.head, &pg.records).map(|r| r.len())
}

const T: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
fn pcr() -> String {
    "5a".repeat(48)
}

fn honest(p: &Profile) -> (String, Value) {
    let s = format!("tenant:{T}");
    let events = vec![
        tagkey_event(p, &s),
        ev(&s, "rulebook.version", json!({"n": 2})),
        box_event(&s, Some(T), None, &pcr()),
    ];
    (s.clone(), page(p, &s, &events))
}

#[test]
fn spec_formats_49_honest_stream_verifies_under_both_profiles() {
    for p in profiles() {
        let (_, pg) = honest(&p);
        assert_eq!(verify(&p, &pg), Ok(3), "{p:?}");
    }
}

#[test]
fn spec_formats_49_profiles_are_not_interchangeable() {
    let (_, pg) = honest(&Profile::V49);
    assert!(verify(
        &Profile::Legacy {
            leaf_domain: b"pb-ledger-leaf".to_vec()
        },
        &pg
    )
    .is_err());
}

#[test]
fn spec_formats_49_gap_duplicate_and_reorder_are_refused() {
    let p = Profile::V49;
    let (_, pg) = honest(&p);
    let mut gap = pg.clone();
    gap["records"].as_array_mut().unwrap().remove(1);
    assert!(matches!(
        verify(&p, &gap),
        Err(StreamError::Seq { want: 2, got: 3 })
    ));
    let mut swap = pg.clone();
    swap["records"].as_array_mut().unwrap().swap(1, 2);
    assert!(matches!(verify(&p, &swap), Err(StreamError::Seq { .. })));
}

#[test]
fn spec_formats_49_tampered_event_or_chain_is_refused() {
    let p = Profile::V49;
    let (_, pg) = honest(&p);
    // Tampered event (and its exact bytes) but the old leaf: commitment mismatch.
    let mut t = pg.clone();
    t["records"][1]["event"]["payload"]["n"] = json!(3);
    let tampered = jcs::canonicalize(t["records"][1]["event"].to_string().as_bytes()).unwrap();
    t["records"][1]["event_jcs_b64u"] =
        json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tampered));
    assert_eq!(verify(&p, &t), Err(StreamError::Leaf(2)));
    // Served bytes differ from the exact JCS (§49 P1).
    let mut b = pg.clone();
    b["records"][1]["event"]["payload"]["n"] = json!(3);
    assert_eq!(verify(&p, &b), Err(StreamError::EventBytes(2)));
    // prev does not chain.
    let mut pr = pg.clone();
    pr["records"][2]["prev"] = json!(format!("0x{}", "11".repeat(32)));
    assert_eq!(verify(&p, &pr), Err(StreamError::Prev(3)));
    // A tag made with another key.
    let mut tg = pg.clone();
    tg["records"][0]["tag"] = json!(format!("0x{}", hex::encode(tag(&[9; 32], 1))));
    assert_eq!(verify(&p, &tg), Err(StreamError::Tag(1)));
}

#[test]
fn spec_formats_49_event_must_be_strict_ijson_and_name_this_stream() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    // A record copied from another stream.
    let other = page(
        &p,
        &s,
        &[tagkey_event(&p, &s), ev("tenant:other", "x", json!({}))],
    );
    assert_eq!(verify(&p, &other), Err(StreamError::WrongStream(2)));
    // Duplicate keys in the served event are refused before anything is hashed.
    let (_, pg) = honest(&p);
    let mut raw = serde_json::to_string(&pg).unwrap();
    raw = raw.replacen(
        "\"type\":\"rulebook.version\"",
        "\"type\":\"rulebook.version\",\"type\":\"x\"",
        1,
    );
    let pg2: StreamPage = serde_json::from_str(&raw).unwrap();
    assert!(matches!(
        verify_stream(&p, &pg2.stream, &TAG_KEY, pg2.head, &pg2.records),
        Err(StreamError::Event(2, _))
    ));
}

#[test]
fn spec_formats_49_record_one_must_commit_to_the_tag_key() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    let wrong_c = page(
        &p,
        &s,
        &[ev(
            &s,
            "ledger.tag_key_committed",
            json!({"c": "00".repeat(32), "key_version": 1}),
        )],
    );
    assert_eq!(verify(&p, &wrong_c), Err(StreamError::TagKeyCommitment));
    let extra = page(
        &p,
        &s,
        &[ev(
            &s,
            "ledger.tag_key_committed",
            json!({"c": hex::encode(tag_key_commitment(&p, &s, &TAG_KEY)), "key_version": 1, "x": 1}),
        )],
    );
    // A payload of the wrong shape is malformed (pb-ledger ParseTagKeyCommit), not a mismatch.
    assert_eq!(verify(&p, &extra), Err(StreamError::TagKeyMalformed(1)));
    let not_first = page(&p, &s, &[ev(&s, "rulebook.version", json!({}))]);
    assert_eq!(verify(&p, &not_first), Err(StreamError::TagKeyCommitment));
    let pg: StreamPage = serde_json::from_value(honest(&p).1).unwrap();
    assert_eq!(
        verify_stream(&p, &pg.stream, &[7; 16], pg.head, &pg.records),
        Err(StreamError::TagKeyLength)
    );
}

#[test]
fn spec_formats_49_8_box_records_must_sit_in_the_stream_they_name() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    let other_tenant = page(
        &p,
        &s,
        &[
            tagkey_event(&p, &s),
            box_event(&s, Some("bbbb"), None, &pcr()),
        ],
    );
    assert_eq!(verify(&p, &other_tenant), Err(StreamError::BoxPlacement(2)));
    let i = format!("identity:{T}");
    let ok_identity = page(
        &p,
        &i,
        &[
            tagkey_event(&p, &i),
            box_event(&i, Some("bb".repeat(32).as_str()), Some(T), &pcr()),
        ],
    );
    assert_eq!(verify(&p, &ok_identity), Ok(2));
    let boxs = page(
        &p,
        "box",
        &[
            tagkey_event(&p, "box"),
            box_event("box", None, None, &pcr()),
        ],
    );
    assert_eq!(verify(&p, &boxs), Ok(2));
    let box_named = page(
        &p,
        "box",
        &[
            tagkey_event(&p, "box"),
            box_event("box", Some(T), None, &pcr()),
        ],
    );
    assert_eq!(verify(&p, &box_named), Err(StreamError::BoxPlacement(2)));
    let zero = page(
        &p,
        &s,
        &[
            tagkey_event(&p, &s),
            box_event(&s, Some(T), None, &"0".repeat(96)),
        ],
    );
    assert_eq!(verify(&p, &zero), Err(StreamError::BoxPcr0(2)));
}

#[test]
fn spec_formats_49_3_head_beyond_served_records_is_withholding() {
    let p = Profile::V49;
    let (_, mut pg) = honest(&p);
    pg["head"] = json!(5);
    assert_eq!(
        verify(&p, &pg),
        Err(StreamError::Truncated { head: 5, last: 3 })
    );
}

fn verify_raw(
    p: &Profile,
    v: &Value,
) -> Result<Vec<caphub_verify::ledger::stream::VerifiedRecord>, StreamError> {
    let pg: StreamPage = serde_json::from_value(v.clone()).unwrap();
    verify_stream(p, &pg.stream, &TAG_KEY, pg.head, &pg.records)
}

#[test]
fn spec_formats_49_1_served_event_bytes_must_be_exact_b64url() {
    let p = Profile::V49;
    let (_, pg) = honest(&p);
    let good = pg["records"][1]["event_jcs_b64u"]
        .as_str()
        .unwrap()
        .to_string();
    for bad in [
        "!!!".to_string(),
        format!("{good}="),
        good[..good.len() - 1].to_string(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{}"),
    ] {
        let mut t = pg.clone();
        t["records"][1]["event_jcs_b64u"] = json!(bad);
        assert_eq!(verify(&p, &t), Err(StreamError::EventBytes(2)), "{bad:?}");
    }
    // The served event may be any spelling of the same JSON; the canonical bytes are what count.
    let mut spelled = serde_json::to_string(&pg).unwrap();
    spelled = spelled.replacen("{\"n\":2}", "{ \"n\" : 2.0e0 }", 1);
    let sp: StreamPage = serde_json::from_str(&spelled).unwrap();
    assert_eq!(
        verify_stream(&p, &sp.stream, &TAG_KEY, sp.head, &sp.records).map(|r| r.len()),
        Ok(3)
    );
}

#[test]
fn spec_formats_49_2_salt_is_32_bytes_standard_base64() {
    let p = Profile::V49;
    let (_, pg) = honest(&p);
    let std = base64::engine::general_purpose::STANDARD;
    for bad in [
        std.encode([1u8; 31]),
        std.encode([1u8; 33]),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1u8; 32]),
        String::new(),
    ] {
        let mut t = pg.clone();
        t["records"][0]["salt"] = json!(bad);
        assert_eq!(
            verify(&p, &t),
            Err(StreamError::Field(1, "salt")),
            "{bad:?}"
        );
    }
}

#[test]
fn spec_formats_49_2_prev_tag_and_leaf_must_be_0x_hashes() {
    let p = Profile::V49;
    let (_, pg) = honest(&p);
    let mut t = pg.clone();
    t["records"][0]["prev"] = json!("00".repeat(32));
    assert_eq!(verify(&p, &t), Err(StreamError::Field(1, "prev")));
    let mut t = pg.clone();
    t["records"][1]["prev"] = json!("0x12");
    assert_eq!(verify(&p, &t), Err(StreamError::Field(2, "prev")));
    let mut t = pg.clone();
    let bare = t["records"][1]["tag"].as_str().unwrap()[2..].to_string();
    t["records"][1]["tag"] = json!(bare);
    assert_eq!(verify(&p, &t), Err(StreamError::Tag(2)));
    let mut t = pg.clone();
    t["records"][2]["leaf"] = json!("0x");
    assert_eq!(verify(&p, &t), Err(StreamError::Leaf(3)));
    let mut t = pg.clone();
    t["records"][2]["proof"] = json!(["0x00"]);
    assert_eq!(verify(&p, &t), Err(StreamError::Field(3, "proof")));
}

#[test]
fn spec_formats_49_seq_starts_at_one_and_short_streams() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    // A stream of just the tag-key record.
    let one = page(&p, &s, &[tagkey_event(&p, &s)]);
    assert_eq!(verify(&p, &one), Ok(1));
    let mut zero = one.clone();
    zero["records"][0]["seq"] = json!(0);
    assert_eq!(verify(&p, &zero), Err(StreamError::Seq { want: 1, got: 0 }));
    // An empty stream verifies nothing; with a head above 0 it is withholding.
    let empty = json!({"stream": s, "head": 0, "records": []});
    assert_eq!(verify(&p, &empty), Ok(0));
    let mut withheld = empty.clone();
    withheld["head"] = json!(1);
    assert_eq!(
        verify(&p, &withheld),
        Err(StreamError::Truncated { head: 1, last: 0 })
    );
    // A head below what was served is not a fault (a page fetched before later appends).
    let (_, mut pg) = honest(&p);
    pg["head"] = json!(1);
    assert_eq!(verify(&p, &pg), Ok(3));
}

#[test]
fn spec_formats_49_verified_records_carry_the_served_placement() {
    let p = Profile::V49;
    let (_, mut pg) = honest(&p);
    let sib = format!("0x{}", "11".repeat(32));
    pg["records"][0]["epoch"] = json!(3);
    pg["records"][1]["epoch"] = json!(4);
    pg["records"][1]["index"] = json!(9);
    pg["records"][1]["proof"] = json!([sib]);
    let r = verify_raw(&p, &pg).unwrap();
    assert_eq!(r[0].epoch, Some(3));
    assert_eq!(r[0].proof, None);
    assert_eq!(r[2].epoch, None);
    assert_eq!(r[1].seq, 2);
    assert_eq!(r[1].epoch, Some(4));
    assert_eq!(r[1].index, 9);
    assert_eq!(r[1].proof, Some(vec![[0x11; 32]]));
    assert_eq!(r[1].tag, tag(&TAG_KEY, 2));
}

#[test]
fn spec_formats_49_3_record_one_commitment_shape() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    let c = hex::encode(tag_key_commitment(&p, &s, &TAG_KEY));
    let other_stream_c = hex::encode(tag_key_commitment(&p, "tenant:other", &TAG_KEY));
    // Malformed payloads (pb-ledger ParseTagKeyCommit): exactly {c: 64 lowercase hex,
    // key_version >= 1}.
    for payload in [
        json!({"c": c, "key_version": 0}),
        json!({"c": c, "key_version": "1"}),
        json!({"c": c, "key_version": -1}),
        json!({"c": c}),
        json!({"key_version": 1, "x": c}),
        json!({"c": c.to_uppercase(), "key_version": 1}),
        json!({"c": format!("0x{c}"), "key_version": 1}),
        json!({"c": &c[2..], "key_version": 1}),
        json!([c, 1]),
    ] {
        let pg = page(
            &p,
            &s,
            &[ev(&s, "ledger.tag_key_committed", payload.clone())],
        );
        assert_eq!(
            verify(&p, &pg),
            Err(StreamError::TagKeyMalformed(1)),
            "{payload}"
        );
    }
    // Well formed, but a commitment to another stream's key.
    let pg = page(
        &p,
        &s,
        &[ev(
            &s,
            "ledger.tag_key_committed",
            json!({"c": other_stream_c, "key_version": 1}),
        )],
    );
    assert_eq!(verify(&p, &pg), Err(StreamError::TagKeyCommitment));
    // Record 1 must be the version-1 commitment: a later version there is refused.
    for v in [2, 7] {
        let pg = page(
            &p,
            &s,
            &[ev(
                &s,
                "ledger.tag_key_committed",
                json!({"c": c, "key_version": v}),
            )],
        );
        assert_eq!(
            verify(&p, &pg),
            Err(StreamError::TagKeyVersion {
                seq: 1,
                got: v,
                want: 1
            })
        );
    }
    // The commitment in record 1 is for this stream and key under the Legacy profile too.
    let lp = Profile::Legacy {
        leaf_domain: b"pb-ledger-leaf".to_vec(),
    };
    let v49_c = page(
        &lp,
        &s,
        &[ev(
            &s,
            "ledger.tag_key_committed",
            json!({"c": c, "key_version": 1}),
        )],
    );
    assert_eq!(verify(&lp, &v49_c), Err(StreamError::TagKeyCommitment));
}

#[test]
fn spec_formats_49_event_stream_field_is_required() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    let mut no_stream = ev(&s, "x", json!({}));
    no_stream.as_object_mut().unwrap().remove("stream");
    let pg = page(&p, &s, &[tagkey_event(&p, &s), no_stream]);
    assert_eq!(verify(&p, &pg), Err(StreamError::WrongStream(2)));
    // The stream name is compared exactly (no case folding, no prefix match).
    let upper = page(
        &p,
        &s,
        &[tagkey_event(&p, &s), ev(&s.to_uppercase(), "x", json!({}))],
    );
    assert_eq!(verify(&p, &upper), Err(StreamError::WrongStream(2)));
}

#[test]
fn spec_formats_49_8_box_record_placement_for_both_named_streams() {
    let p = Profile::V49;
    let (t, i) = (format!("tenant:{T}"), format!("identity:{T}"));
    // A record naming a tenant AND an identity belongs in both streams.
    for s in [&t, &i] {
        let pg = page(
            &p,
            s,
            &[tagkey_event(&p, s), box_event(s, Some(T), Some(T), &pcr())],
        );
        assert_eq!(verify(&p, &pg), Ok(2), "{s}");
    }
    // An identity stream holding a record that names only a tenant, or another identity.
    for (tenant, identity) in [(Some(T), None), (None, Some("bbbb")), (None, None)] {
        let pg = page(
            &p,
            &i,
            &[
                tagkey_event(&p, &i),
                box_event(&i, tenant, identity, &pcr()),
            ],
        );
        assert_eq!(
            verify(&p, &pg),
            Err(StreamError::BoxPlacement(2)),
            "{tenant:?} {identity:?}"
        );
    }
    // A tenant stream with a record naming only the identity.
    let pg = page(
        &p,
        &t,
        &[tagkey_event(&p, &t), box_event(&t, None, Some(T), &pcr())],
    );
    assert_eq!(verify(&p, &pg), Err(StreamError::BoxPlacement(2)));
    // Box records never sit in other streams.
    for s in ["platform", "tenant", "boxes"] {
        let pg = page(
            &p,
            s,
            &[tagkey_event(&p, s), box_event(s, None, None, &pcr())],
        );
        assert_eq!(verify(&p, &pg), Err(StreamError::BoxPlacement(2)), "{s}");
    }
}

#[test]
fn spec_formats_49_8_box_pcr0_must_be_96_hex_and_non_zero() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    let mut missing = box_event(&s, Some(T), None, &pcr());
    missing["payload"]["record"]
        .as_object_mut()
        .unwrap()
        .remove("box_pcr0");
    let mut numeric = box_event(&s, Some(T), None, &pcr());
    numeric["payload"]["record"]["box_pcr0"] = json!(5);
    for e in [
        box_event(&s, Some(T), None, &"5a".repeat(47)),
        box_event(&s, Some(T), None, &format!("{}5", "5a".repeat(48))),
        box_event(&s, Some(T), None, &format!("{}5g", "5a".repeat(47))),
        box_event(&s, Some(T), None, ""),
        missing,
        numeric,
    ] {
        let pg = page(&p, &s, &[tagkey_event(&p, &s), e.clone()]);
        assert_eq!(verify(&p, &pg), Err(StreamError::BoxPcr0(2)), "{e}");
    }
    // A single non-zero nibble is enough.
    let pg = page(
        &p,
        &s,
        &[
            tagkey_event(&p, &s),
            box_event(&s, Some(T), None, &format!("{}1", "0".repeat(95))),
        ],
    );
    assert_eq!(verify(&p, &pg), Ok(2));
}

#[test]
fn spec_formats_49_1_event_bytes_required_under_49_optional_for_legacy() {
    let v49 = Profile::V49;
    let (_, mut pg) = honest(&v49);
    pg["records"][1]
        .as_object_mut()
        .unwrap()
        .remove("event_jcs_b64u");
    assert_eq!(verify(&v49, &pg), Err(StreamError::EventBytesMissing(2)));
    let mut null = honest(&v49).1;
    null["records"][0]["event_jcs_b64u"] = Value::Null;
    assert_eq!(verify(&v49, &null), Err(StreamError::EventBytesMissing(1)));
    // pb-ledger's pre-§49 server may omit it (migration profile only).
    let lp = Profile::Legacy {
        leaf_domain: b"pb-ledger-leaf".to_vec(),
    };
    let (_, mut lpg) = honest(&lp);
    for r in lpg["records"].as_array_mut().unwrap() {
        r.as_object_mut().unwrap().remove("event_jcs_b64u");
    }
    assert_eq!(verify(&lp, &lpg), Ok(3));
}

#[test]
fn spec_formats_49_epochs_grow_and_nothing_is_anchored_after_pending() {
    let p = Profile::V49;
    let (_, pg) = honest(&p);
    let with = |e: [Option<u64>; 3]| {
        let mut t = pg.clone();
        for (i, x) in e.iter().enumerate() {
            t["records"][i]["epoch"] = json!(x);
        }
        verify(&p, &t)
    };
    assert_eq!(with([Some(1), Some(1), Some(2)]), Ok(3));
    assert_eq!(with([Some(1), Some(3), None]), Ok(3));
    assert_eq!(with([None, None, None]), Ok(3));
    assert_eq!(
        with([Some(2), Some(1), Some(2)]),
        Err(StreamError::EpochOrder {
            seq: 2,
            epoch: 1,
            prev: 2
        })
    );
    assert_eq!(
        with([Some(1), None, Some(1)]),
        Err(StreamError::AnchoredAfterPending(3))
    );
    assert_eq!(
        with([None, Some(1), Some(1)]),
        Err(StreamError::AnchoredAfterPending(2))
    );
}

#[test]
fn spec_formats_49_8_box_pcr0_and_stream_ids_are_lowercase_hex() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    // pb-ledger's boxrecord accepts only ^[0-9a-f]{96}$.
    let upper = page(
        &p,
        &s,
        &[
            tagkey_event(&p, &s),
            box_event(&s, Some(T), None, &"5A".repeat(48)),
        ],
    );
    assert_eq!(verify(&p, &upper), Err(StreamError::BoxPcr0(2)));
    // A tenant id in another case, or of another shape, never matches (nor counts as absent).
    let up_t = T.to_uppercase();
    let su = format!("tenant:{up_t}");
    let pg = page(
        &p,
        &su,
        &[
            tagkey_event(&p, &su),
            box_event(&su, Some(up_t.as_str()), None, &pcr()),
        ],
    );
    assert_eq!(verify(&p, &pg), Err(StreamError::BoxPlacement(2)));
    for bad in [json!(""), json!(5), json!([T]), json!({"id": T})] {
        let mut e = box_event("box", None, None, &pcr());
        e["payload"]["record"]["tenant"] = bad.clone();
        let pg = page(&p, "box", &[tagkey_event(&p, "box"), e]);
        assert_eq!(verify(&p, &pg), Err(StreamError::BoxPlacement(2)), "{bad}");
    }
    // An absent tenant/identity places like null in the box stream, but it is not the canonical
    // encoding of its BoxRecord (which spells both nulls): refused (F1, see the dedicated test).
    let mut e = box_event("box", None, None, &pcr());
    let rec = e["payload"]["record"].as_object_mut().unwrap();
    rec.remove("tenant");
    rec.remove("identity");
    seal("box", &mut e);
    let pg = page(&p, "box", &[tagkey_event(&p, "box"), e]);
    let r = verify(&p, &pg);
    assert!(
        matches!(&r, Err(StreamError::BoxEnvelope(2, m)) if m.contains("canonical encoding")),
        "{r:?}"
    );
}

/// A tenant stream: the tag-key record, then `e` as record 2.
fn with_box(p: &Profile, e: Value) -> Value {
    let s = format!("tenant:{T}");
    page(p, &s, &[tagkey_event(p, &s), e])
}

#[test]
fn spec_formats_49_5_box_envelope_is_derived_from_the_record() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    let good = box_event(&s, Some(T), None, &pcr());
    assert_eq!(verify(&p, &with_box(&p, good.clone())), Ok(2));
    let hash = good["payload"]["record_hash"].as_str().unwrap().to_string();
    // Precondition for the re-spelling case below: AT's canonical time drops the trailing zero.
    assert_eq!(good["occurred_at"], json!("2026-12-06T23:33:20.12Z"));
    type Edit = (&'static str, &'static str, Box<dyn Fn(&mut Value)>);
    let hash2 = hash.clone();
    let hash3 = hash.clone();
    let edits: Vec<Edit> = vec![
        (
            "record_hash of nothing",
            "record_hash",
            Box::new(|e| e["payload"]["record_hash"] = json!("00".repeat(32))),
        ),
        (
            "record_hash in upper case",
            "record_hash",
            Box::new(move |e| e["payload"]["record_hash"] = json!(hash.to_uppercase())),
        ),
        (
            "record edited after hashing",
            "record_hash",
            Box::new(|e| e["payload"]["record"]["v"] = json!(2)),
        ),
        (
            "occurred_at 1 ms later",
            "occurred_at",
            Box::new(|e| e["occurred_at"] = json!(format_time_ms(AT + 1).unwrap())),
        ),
        (
            "occurred_at 1 ms earlier",
            "occurred_at",
            Box::new(|e| e["occurred_at"] = json!(format_time_ms(AT - 1).unwrap())),
        ),
        (
            "occurred_at same instant, other spelling",
            "occurred_at",
            Box::new(|e| e["occurred_at"] = json!("2026-12-06T23:33:20.120Z")),
        ),
        (
            "occurred_at missing",
            "occurred_at",
            Box::new(|e| {
                e.as_object_mut().unwrap().remove("occurred_at");
            }),
        ),
        (
            "event_id of the record's copy in another stream",
            "event_id",
            Box::new(move |e| e["event_id"] = json!(box_event_id(AT as u64, "box", &hash2))),
        ),
        (
            "event_id for another time",
            "event_id",
            Box::new(move |e| {
                e["event_id"] = json!(box_event_id(AT as u64 + 1, &format!("tenant:{T}"), &hash3))
            }),
        ),
        (
            "event_id missing",
            "event_id",
            Box::new(|e| {
                e.as_object_mut().unwrap().remove("event_id");
            }),
        ),
        (
            "extra payload key",
            "exactly",
            Box::new(|e| e["payload"]["x"] = json!(1)),
        ),
        (
            "payload without record_hash",
            "exactly",
            Box::new(|e| {
                e["payload"].as_object_mut().unwrap().remove("record_hash");
            }),
        ),
        (
            "record_hash not a string",
            "exactly",
            Box::new(|e| e["payload"]["record_hash"] = json!(1)),
        ),
    ];
    for (name, what, edit) in edits {
        let mut e = good.clone();
        edit(&mut e);
        let r = verify(&p, &with_box(&p, e));
        assert!(
            matches!(&r, Err(StreamError::BoxEnvelope(2, m)) if m.contains(what)),
            "{name}: {r:?}"
        );
    }
    // A record without an integer `at` is not a BoxRecord (nor has it a derivable envelope).
    let mut e = good.clone();
    e["payload"]["record"]["at"] = json!("1796600000120");
    let rec = e["payload"]["record"].clone();
    let canonical = jcs::canonicalize(rec.to_string().as_bytes()).unwrap();
    e["payload"]["record_hash"] = json!(hex::encode(sha2::Sha256::digest(&canonical)));
    let r = verify(&p, &with_box(&p, e));
    assert!(
        matches!(&r, Err(StreamError::BoxEnvelope(2, m)) if m.contains("not a valid BoxRecord")),
        "{r:?}"
    );
}

#[test]
fn spec_formats_49_5_box_envelope_whole_second_time_has_no_fraction() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    let at = 1_796_600_000_000i64;
    let mut rec = box_rec(Some(T), None, &pcr());
    rec["at"] = json!(at);
    let e = box_record_event(&s, rec);
    assert_eq!(e["occurred_at"], json!("2026-12-06T23:33:20Z"));
    assert_eq!(verify(&p, &with_box(&p, e.clone())), Ok(2));
    let mut padded = e;
    padded["occurred_at"] = json!("2026-12-06T23:33:20.000Z");
    assert!(matches!(
        verify(&p, &with_box(&p, padded)),
        Err(StreamError::BoxEnvelope(2, _))
    ));
}

fn commit(stream: &str, c: &str, v: u64) -> Value {
    ev(
        stream,
        "ledger.tag_key_committed",
        json!({"c": c, "key_version": v}),
    )
}

#[test]
fn spec_formats_49_3_later_tag_key_commitments_carry_consecutive_versions() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    // A rotation commits to a key the verifier does not hold; only its shape and version count.
    let rotated = hex::encode(tag_key_commitment(&p, &s, &[8; 32]));
    let rb = ev(&s, "rulebook.version", json!({"n": 2}));
    let first = tagkey_event(&p, &s);
    let ok = page(
        &p,
        &s,
        &[first.clone(), rb.clone(), commit(&s, &rotated, 2)],
    );
    assert_eq!(verify(&p, &ok), Ok(3));
    let ok3 = page(
        &p,
        &s,
        &[
            first.clone(),
            commit(&s, &rotated, 2),
            rb.clone(),
            commit(&s, &rotated, 3),
        ],
    );
    assert_eq!(verify(&p, &ok3), Ok(4));
    for (later, seq, got, want) in [
        (vec![commit(&s, &rotated, 1)], 2, 1, 2),
        (vec![commit(&s, &rotated, 3)], 2, 3, 2),
        (vec![rb.clone(), commit(&s, &rotated, 7)], 3, 7, 2),
        (
            vec![commit(&s, &rotated, 2), commit(&s, &rotated, 2)],
            3,
            2,
            3,
        ),
    ] {
        let mut events = vec![first.clone()];
        events.extend(later);
        assert_eq!(
            verify(&p, &page(&p, &s, &events)),
            Err(StreamError::TagKeyVersion { seq, got, want }),
            "seq {seq}: {got}"
        );
    }
    // A malformed later commitment is refused, not skipped.
    for bad in [
        json!({"c": rotated, "key_version": 2, "x": 1}),
        json!({"c": rotated.to_uppercase(), "key_version": 2}),
        json!({"c": rotated, "key_version": 0}),
        json!({"key_version": 2}),
    ] {
        let pg = page(
            &p,
            &s,
            &[
                first.clone(),
                ev(&s, "ledger.tag_key_committed", bad.clone()),
            ],
        );
        assert_eq!(
            verify(&p, &pg),
            Err(StreamError::TagKeyMalformed(2)),
            "{bad}"
        );
    }
}

#[test]
fn spec_formats_49_served_record_and_page_refuse_unknown_fields_anchor_is_untrusted() {
    let p = Profile::V49;
    let (_, pg) = honest(&p);
    let parse = |v: &Value| serde_json::from_value::<StreamPage>(v.clone());
    let mut rec_extra = pg.clone();
    rec_extra["records"][1]["anchored"] = json!(true);
    assert!(parse(&rec_extra).is_err());
    let mut page_extra = pg.clone();
    page_extra["next"] = json!("cursor");
    assert!(parse(&page_extra).is_err());
    // The read API's anchor block is accepted in any shape and changes nothing verified.
    for anchor in [
        json!({"chain_id": 8453, "tx": "0xabc", "epoch_root": "0x00"}),
        json!("anything"),
        json!(null),
        json!([1, 2]),
    ] {
        let mut t = pg.clone();
        for r in t["records"].as_array_mut().unwrap() {
            r["anchor"] = anchor.clone();
        }
        let parsed = parse(&t).unwrap();
        assert!(parsed.records[0].anchor.is_some() || anchor.is_null());
        assert_eq!(verify(&p, &t), Ok(3), "{anchor}");
    }
}

// ---------- F1: one encoding of a box record; F6: the actor is the record key; F2: no replay ----------

#[test]
fn spec_formats_49_5_box_record_must_be_the_canonical_encoding_of_a_box_record() {
    let p = Profile::V49;
    let good = box_event("box", None, None, &pcr());
    assert_eq!(
        verify(
            &p,
            &page(&p, "box", &[tagkey_event(&p, "box"), good.clone()])
        ),
        Ok(2)
    );
    // The same record with its explicit nulls dropped (top level, or inside the body), under a
    // recomputed record_hash and event_id: it parses to the very same BoxRecord, so the box's
    // signature would verify for it too; only the encoding tells the copies apart.
    type Drop = (&'static str, fn(&mut serde_json::Map<String, Value>));
    let drops: [Drop; 3] = [
        ("tenant and identity", |r| {
            r.remove("tenant");
            r.remove("identity");
        }),
        ("identity", |r| {
            r.remove("identity");
        }),
        ("body.prev_boot_id", |r| {
            r["body"].as_object_mut().unwrap().remove("prev_boot_id");
        }),
    ];
    let original: pb_formats::record::BoxRecord =
        serde_json::from_value(good["payload"]["record"].clone()).unwrap();
    for (name, drop) in drops {
        let mut e = good.clone();
        drop(e["payload"]["record"].as_object_mut().unwrap());
        seal("box", &mut e);
        assert_ne!(e["payload"]["record_hash"], good["payload"]["record_hash"]);
        let same: pb_formats::record::BoxRecord =
            serde_json::from_value(e["payload"]["record"].clone()).unwrap();
        assert_eq!(same, original, "{name}");
        let r = verify(&p, &page(&p, "box", &[tagkey_event(&p, "box"), e]));
        assert!(
            matches!(&r, Err(StreamError::BoxEnvelope(2, m))
                if *m == "record is not the canonical encoding of its BoxRecord"),
            "{name}: {r:?}"
        );
    }
    // Records that are not BoxRecords at all, each correctly hashed and enveloped.
    let s = format!("tenant:{T}");
    let old_shape = json!({"tenant": T, "identity": null, "box_pcr0": pcr(), "v": 1, "at": AT});
    let mut no_body = box_rec(Some(T), None, &pcr());
    no_body.as_object_mut().unwrap().remove("body");
    let mut extra = box_rec(Some(T), None, &pcr());
    extra["x"] = json!(1);
    let mut seq_str = box_rec(Some(T), None, &pcr());
    seq_str["seq"] = json!("1");
    let mut bad_kind = box_rec(Some(T), None, &pcr());
    bad_kind["body"]["kind"] = json!("reboot");
    for (name, rec) in [
        ("pre-F1 fixture shape", old_shape),
        ("no body", no_body),
        ("unknown field", extra),
        ("seq as string", seq_str),
        ("unknown body kind", bad_kind),
    ] {
        let r = verify(&p, &with_box(&p, box_record_event(&s, rec)));
        assert!(
            matches!(&r, Err(StreamError::BoxEnvelope(2, m))
                if *m == "record is not a valid BoxRecord"),
            "{name}: {r:?}"
        );
    }
}

#[test]
fn spec_formats_49_5_box_record_actor_must_be_the_record_key() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    let good = box_event(&s, Some(T), None, &pcr());
    assert_eq!(good["actor"], json!({"kind": "service", "key_id": RK}));
    assert_eq!(verify(&p, &with_box(&p, good.clone())), Ok(2));
    for (name, actor) in [
        (
            "generic ledger actor",
            Some(json!({"kind": "service", "key_id": "ledger"})),
        ),
        (
            "another key",
            Some(json!({"kind": "service", "key_id": "5c".repeat(32)})),
        ),
        (
            "upper-case key",
            Some(json!({"kind": "service", "key_id": RK.to_uppercase()})),
        ),
        ("another kind", Some(json!({"kind": "box", "key_id": RK}))),
        (
            "extra field",
            Some(json!({"kind": "service", "key_id": RK, "x": 1})),
        ),
        ("key only", Some(json!({"key_id": RK}))),
        ("null", Some(Value::Null)),
        ("missing", None),
    ] {
        let mut e = good.clone();
        match actor {
            Some(a) => e["actor"] = a,
            None => {
                e.as_object_mut().unwrap().remove("actor");
            }
        }
        let r = verify(&p, &with_box(&p, e));
        assert!(
            matches!(&r, Err(StreamError::BoxEnvelope(2, m)) if *m == "actor is not the record's key"),
            "{name}: {r:?}"
        );
    }
}

#[test]
fn spec_formats_49_5_box_record_appears_once_per_stream() {
    let s = format!("tenant:{T}");
    let rb = |n: u64| ev(&s, "rulebook.version", json!({ "n": n }));
    let e = box_event(&s, Some(T), None, &pcr());
    // A box record with (boot_id, seq) = ([boot; 16], seq) at `at`, otherwise `e`'s record.
    let at_boot_seq = |boot: u8, seq: u64, at: i64| {
        let mut r = box_rec(Some(T), None, &pcr());
        r["boot_id"] = json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([boot; 16]));
        r["seq"] = json!(seq);
        r["at"] = json!(at);
        box_record_event(&s, r)
    };
    for p in profiles() {
        let tk = tagkey_event(&p, &s);
        // The identical box.record event served again, adjacent or later in the stream.
        let twice = page(&p, &s, &[tk.clone(), e.clone(), e.clone()]);
        assert_eq!(verify(&p, &twice), Err(StreamError::BoxReplay(3)), "{p:?}");
        let later = page(&p, &s, &[tk.clone(), e.clone(), rb(2), e.clone()]);
        assert_eq!(verify(&p, &later), Err(StreamError::BoxReplay(4)), "{p:?}");
        // Two different records (other `at`, so other hash and event id) claiming one boot and seq.
        let other = at_boot_seq(3, 1, AT + 1);
        assert_ne!(other["payload"]["record_hash"], e["payload"]["record_hash"]);
        let same_boot_seq = page(&p, &s, &[tk.clone(), e.clone(), other]);
        assert_eq!(
            verify(&p, &same_boot_seq),
            Err(StreamError::BoxReplay(3)),
            "{p:?}"
        );
        // The next seq of the same boot, and the same seq of another boot, are distinct records.
        let ok = page(
            &p,
            &s,
            &[
                tk.clone(),
                e.clone(),
                at_boot_seq(3, 2, AT + 1),
                at_boot_seq(4, 1, AT + 2),
            ],
        );
        assert_eq!(verify(&p, &ok), Ok(4), "{p:?}");
    }
    // The rule is per stream: one record naming a tenant and an identity sits once in each of
    // the two streams, and each verifies.
    let p = Profile::V49;
    let i = format!("identity:{T}");
    let rec = box_rec(Some(T), Some(T), &pcr());
    let in_t = box_record_event(&s, rec.clone());
    let in_i = box_record_event(&i, rec);
    assert_eq!(
        in_t["payload"]["record_hash"],
        in_i["payload"]["record_hash"]
    );
    assert_eq!(
        verify(
            &p,
            &page(&p, &s, &[tagkey_event(&p, &s), in_t.clone(), rb(2)])
        ),
        Ok(3)
    );
    assert_eq!(
        verify(
            &p,
            &page(
                &p,
                &i,
                &[
                    tagkey_event(&p, &i),
                    in_i,
                    ev(&i, "rulebook.version", json!({"n": 2})),
                ],
            ),
        ),
        Ok(3)
    );
    // ... but not twice in one of them.
    assert_eq!(
        verify(
            &p,
            &page(&p, &s, &[tagkey_event(&p, &s), in_t.clone(), in_t])
        ),
        Err(StreamError::BoxReplay(3))
    );
}

/// FORMATS §71.138 / §71.139 (contracts-v0.54, next EIF): `verify stream` reads a KeyCheck whose
/// exchange refused the source IP, and a KeyCheckFailing of each class; a class outside the
/// shared rule (`pb_formats::record::key_check_class_ok`) is refused.
#[test]
fn spec_formats_71_138_139_key_check_records_of_the_next_eif_verify() {
    let p = Profile::V49;
    let s = format!("tenant:{T}");
    let kr = "da824329568320eb7302c062a808a05696cb80ddc5698150c339f74786963e06";
    let with_body = |body: Value| {
        let mut r = box_rec(Some(T), None, &pcr());
        r["body"] = body;
        r
    };
    let check = |refused: bool| {
        let mut v = json!({"trade_only": false, "withdrawals_disabled": false,
            "ip_restricted": true, "ip_locked_to": [], "checked_at": 1_796_600_000_000i64});
        if refused {
            v["source_ip_refused"] = json!(true);
        }
        json!({"kind": "key_check", "key_ref": kr, "verification": v,
               "exchange_key_id": "XOUSqW9bh5WzQ1ekEY", "checked_seq": 3})
    };
    let failing = |class: &str| {
        json!({"kind": "key_check_failing", "key_ref": kr, "checked_seq": 3,
               "exchange_key_id": "XOUSqW9bh5WzQ1ekEY", "class": class, "failures": 1})
    };
    for (name, body) in [
        ("key_check source_ip_refused", check(true)),
        ("key_check without the flag (old bytes)", check(false)),
        ("failing unavailable", failing("unavailable")),
        ("failing internal", failing("internal")),
        ("failing rejected:10010", failing("rejected:10010")),
        ("failing rejected:-1", failing("rejected:-1")),
    ] {
        let r = verify(&p, &with_box(&p, box_record_event(&s, with_body(body))));
        assert_eq!(r, Ok(2), "{name}");
    }
    // An explicit `false` is not the canonical encoding (the field is omitted when false).
    let mut explicit_false = check(false);
    explicit_false["verification"]["source_ip_refused"] = json!(false);
    let r = verify(
        &p,
        &with_box(&p, box_record_event(&s, with_body(explicit_false))),
    );
    assert!(
        matches!(&r, Err(StreamError::BoxEnvelope(2, m)) if m.contains("canonical")),
        "{r:?}"
    );
    for class in [
        "",
        "rejected:",
        "rejected:abc",
        "rejected:1234567890123",
        "Invalid API key XOUSqW9bh5WzQ1ekEY",
        "unavailable ",
    ] {
        let r = verify(
            &p,
            &with_box(&p, box_record_event(&s, with_body(failing(class)))),
        );
        assert!(
            matches!(&r, Err(StreamError::BoxEnvelope(2, m)) if m.contains("class")),
            "{class:?}: {r:?}"
        );
    }
}
