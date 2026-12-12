//! The §49.6 epoch-root vectors (pb-formats `vectors/ledger.epoch_root.json`, FORMATS §59, from
//! pb-ledger; read through `pb_formats::vectors`): the root key derived from a fixed seed (FIPS 204
//! ML-DSA.KeyGen_internal), two valid signed roots, and every invalid one refused in its category.

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use caphub_verify::ledger::epoch::{verify_epoch_root, RootError};
use pb_formats::canonical::canonical_bytes;
use pb_formats::common::Hash32;
use pb_formats::ledger::{EpochRoot, LedgerRootKeyPin, ROOT_SIGNING_PREFIX};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(pb_formats::vectors::LEDGER_EPOCH_ROOT).unwrap()
}

fn pin(v: &Value) -> LedgerRootKeyPin {
    serde_json::from_value(v.clone()).unwrap()
}

/// Category as pb-ledger names it: parse (the file is not a well-formed EpochRoot), key (log or
/// key does not match the pin), signature.
fn outcome(file: &str, p: &LedgerRootKeyPin) -> Result<(), String> {
    let r: EpochRoot = caphub_verify::ledger::epoch::parse_epoch_root(file.as_bytes())
        .map_err(|e| format!("parse: {e}"))?;
    verify_epoch_root(&r, p).map(|_| ()).map_err(|e| {
        match e {
            RootError::Version | RootError::Malformed => "parse",
            RootError::LogId { .. }
            | RootError::PinKey
            | RootError::PinNoKeys
            | RootError::PinFirstEpoch
            | RootError::PinOrder
            | RootError::PinRepeatedKey
            | RootError::KeyId(_) => "key",
            RootError::Signature => "signature",
        }
        .to_string()
            + ": "
            + &e.to_string()
    })
}

#[test]
fn spec_formats_49_6_root_key_from_seed_is_the_pinned_key() {
    let v = vectors();
    // §61.8: vectors carry public values only; each test key seed is SHA-256 of a fixed label.
    // §71.49: two keys, the second from epoch 5.
    let p = pin(&v["pin"]);
    caphub_verify::ledger::epoch::check_pin(&p).unwrap();
    assert_eq!(p.keys.len(), 2);
    assert_eq!((p.keys[0].from_epoch, p.keys[1].from_epoch), (1, 5));
    for (k, label) in p.keys.iter().zip([
        "pb-ledger epoch-root vector key v1",
        "pb-ledger epoch-root vector key v2",
    ]) {
        let seed = hex::decode(Hash32::of(label.as_bytes()).0).unwrap();
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
        let pk = k.public_key.decode().unwrap();
        assert_eq!(kp.public_key().as_ref(), pk.as_slice(), "{label}");
        assert_eq!(Hash32::of(&pk), k.root_key_id, "{label}");
    }
    assert_eq!(
        v["signing_prefix"].as_str().unwrap().as_bytes(),
        ROOT_SIGNING_PREFIX
    );
}

#[test]
fn spec_formats_49_6_valid_epoch_roots_verify_byte_for_byte() {
    let v = vectors();
    let p = pin(&v["pin"]);
    let valid = v["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 4);
    for c in valid {
        let name = c["name"].as_str().unwrap();
        let file = c["file"].as_str().unwrap();
        outcome(file, &p).unwrap_or_else(|e| panic!("{name}: {e}"));
        let r: EpochRoot = serde_json::from_str(file).unwrap();
        let msg = [ROOT_SIGNING_PREFIX, &canonical_bytes(&r.statement).unwrap()].concat();
        assert_eq!(
            hex::encode(&msg),
            c["signing_bytes_hex"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            Hash32::of(&msg).0,
            c["statement_hash"].as_str().unwrap(),
            "{name}"
        );
    }
}

#[test]
fn spec_formats_49_6_invalid_epoch_roots_are_refused_in_pb_ledgers_category() {
    let v = vectors();
    let base = pin(&v["pin"]);
    let invalid = v["invalid"].as_array().unwrap();
    // 23 at contracts-v0.27; pb-ledger adds cases (e.g. "epoch 0"), and every one must be refused.
    assert!(invalid.len() >= 23, "{}", invalid.len());
    let mut wrong = Vec::new();
    for c in invalid {
        let name = c["name"].as_str().unwrap();
        let p = c.get("pin").map(pin).unwrap_or_else(|| base.clone());
        let want = c["error"].as_str().unwrap();
        // A known category, so an empty or new label cannot match any refusal by prefix.
        assert!(
            ["parse", "key", "signature"].contains(&want),
            "{name}: error {want:?}"
        );
        match outcome(c["file"].as_str().unwrap(), &p) {
            Ok(()) => wrong.push(format!("{name}: ACCEPTED (want {want})")),
            Err(e) if !e.starts_with(want) => wrong.push(format!("{name}: {e} (want {want})")),
            Err(_) => {}
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn spec_formats_71_49_invalid_pins_are_refused_in_pb_ledgers_category() {
    // Each `pin` is the exact file bytes: "parse" when it is not a well-formed pin (including the
    // single-key shape from before contracts-v0.41), "key" when check_pin refuses it.
    let v = vectors();
    let cases = v["invalid_pins"].as_array().unwrap();
    assert!(cases.len() >= 11, "{}", cases.len());
    let mut wrong = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let want = c["error"].as_str().unwrap();
        assert!(["parse", "key"].contains(&want), "{name}: error {want:?}");
        let bytes = c["pin"].as_str().unwrap().as_bytes();
        let got = match pb_formats::canonical::from_slice_checked::<LedgerRootKeyPin>(bytes) {
            Err(_) => "parse",
            Ok(p) => match caphub_verify::ledger::epoch::check_pin(&p) {
                Err(_) => "key",
                Ok(()) => "ACCEPTED",
            },
        };
        if got != want {
            wrong.push(format!("{name}: {got} (want {want})"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Keccak-f[1600] (FIPS 202), a test-only oracle: aws-lc-rs exposes neither SHAKE nor external-μ.
fn keccak_f(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    const ROT: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    for rc in RC {
        let c: Vec<u64> = (0..5)
            .map(|x| (0..5).fold(0, |s, y| s ^ a[x + 5 * y]))
            .collect();
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x + 5 * y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

fn shake256(msg: &[u8], out_len: usize) -> Vec<u8> {
    const RATE: usize = 136;
    let mut st = [0u64; 25];
    let mut padded = msg.to_vec();
    padded.push(0x1f);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    *padded.last_mut().unwrap() |= 0x80;
    for block in padded.chunks(RATE) {
        for (i, w) in block.chunks(8).enumerate() {
            st[i] ^= u64::from_le_bytes(w.try_into().unwrap());
        }
        keccak_f(&mut st);
    }
    let mut out = Vec::new();
    loop {
        for w in &st[..RATE / 8] {
            out.extend(w.to_le_bytes());
        }
        if out.len() >= out_len {
            out.truncate(out_len);
            return out;
        }
        keccak_f(&mut st);
    }
}

#[test]
fn spec_formats_49_6_external_mu_matches_pb_ledger() {
    // The oracle itself: FIPS 202 SHAKE256(""); tr over the 1952-byte key exercises multi-block.
    assert_eq!(
        hex::encode(shake256(b"", 32)),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    );
    let v = vectors();
    let p = pin(&v["pin"]);
    for c in v["valid"].as_array().unwrap() {
        // The key in force for the root's epoch (§71.49).
        let r: EpochRoot = serde_json::from_str(c["file"].as_str().unwrap()).unwrap();
        let k = p
            .keys
            .iter()
            .rev()
            .find(|k| k.from_epoch <= r.statement.epoch)
            .unwrap();
        let pk = k.public_key.decode().unwrap();
        // FIPS 204 pure ML-DSA, empty context: μ = SHAKE256(tr ‖ 0x00 ‖ 0x00 ‖ M, 64), tr = SHAKE256(pk, 64).
        let tr = shake256(&pk, 64);
        let m = hex::decode(c["signing_bytes_hex"].as_str().unwrap()).unwrap();
        let mu = shake256(&[tr.as_slice(), &[0, 0], &m].concat(), 64);
        assert_eq!(
            hex::encode(mu),
            c["mu_hex"].as_str().unwrap(),
            "{}",
            c["name"]
        );
    }
}
