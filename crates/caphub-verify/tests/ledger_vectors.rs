//! pb-ledger's cross-language vectors (pb-formats `vectors/ledger.vectors.json` and
//! `ledger.tagcommit.json`, FORMATS §59, read through `pb_formats::vectors`) through the Rust
//! proof-ledger primitives under the FORMATS §49 profile (leaf domain and tag-key domain from pb-formats, 0x02 padding leaves).

use caphub_verify::ledger::core::*;
use caphub_verify::ledger::jcs;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(pb_formats::vectors::LEDGER_VECTORS).unwrap()
}

fn h(v: &Value) -> H {
    parse_hash(v.as_str().unwrap()).unwrap_or_else(|| panic!("hash {v}"))
}

/// FORMATS §61.8: the vectors hold no secrets; each test key or secret is named by a label and
/// derived as SHA-256("ledger-vectors/" ‖ label).
fn derived(label: &Value) -> Vec<u8> {
    let l = label.as_str().unwrap_or_else(|| panic!("label {label}"));
    let h = pb_formats::common::Hash32::of(format!("ledger-vectors/{l}").as_bytes());
    hex::decode(&h.0).unwrap()
}
fn hs(v: &Value) -> Vec<H> {
    v.as_array().unwrap().iter().map(h).collect()
}

fn profile(v: &Value) -> Profile {
    // The vectors are the §49 profile: their domain is pb-formats' constant.
    assert_eq!(
        v["leaf_domain"].as_str().unwrap().as_bytes(),
        pb_formats::ledger::LEAF_DOMAIN
    );
    Profile::V49
}

#[test]
fn spec_formats_49_jcs_vectors_strict() {
    let v = vectors();
    let mut n = 0;
    for c in v["jcs"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let owned: Vec<u8> = match c.get("input_hex").and_then(Value::as_str) {
            Some(hx) => parse_hex_bytes(hx).unwrap(),
            None => c["input"].as_str().unwrap().as_bytes().to_vec(),
        };
        let input = owned.as_slice();
        match c.get("canonical").and_then(Value::as_str) {
            Some(want) => assert_eq!(
                String::from_utf8(
                    jcs::canonicalize(input).unwrap_or_else(|e| panic!("{name}: {e}"))
                )
                .unwrap(),
                want,
                "{name}"
            ),
            // Both error classes are refused here (error=parse may be skipped only by a
            // JSON.parse-based port; this parser is strict).
            None => assert!(jcs::canonicalize(input).is_err(), "{name} must be refused"),
        }
        n += 1;
    }
    assert!(n > 20);
}

#[test]
fn spec_formats_49_stream_commitments_and_chain() {
    let v = vectors();
    let p = profile(&v);
    for s in v["streams"].as_array().unwrap() {
        let tag_key = derived(&s["tag_key_label"]);
        let mut prev = [0u8; 32];
        for r in s["records"].as_array().unwrap() {
            let seq = r["seq"].as_u64().unwrap();
            let salt = parse_hex_bytes(r["salt"].as_str().unwrap()).unwrap();
            let event_jcs = r["event_jcs"].as_str().unwrap().as_bytes();
            // JCS of the event object equals the published event_jcs.
            let ev =
                jcs::canonicalize(serde_json::to_string(&r["event"]).unwrap().as_bytes()).unwrap();
            assert_eq!(ev, event_jcs, "seq {seq}");
            assert_eq!(
                h(&r["prev"]),
                prev,
                "prev chains to the previous leaf (seq {seq})"
            );
            let c = commitment(&salt, event_jcs, seq, &prev);
            assert_eq!(c, h(&r["c"]), "c (seq {seq})");
            let t = tag(&tag_key, seq);
            assert_eq!(t, h(&r["tag"]), "tag (seq {seq})");
            let l = leaf(&p, &t, &c);
            assert_eq!(l, h(&r["leaf"]), "leaf (seq {seq})");
            prev = l;
        }
    }
}

#[test]
fn spec_formats_49_padding_pairs() {
    let v = vectors();
    let p = profile(&v);
    let pad = &v["padding"];
    let secret = derived(&pad["padding_secret_label"]);
    for c in pad["cases"].as_array().unwrap() {
        let n = c["n"].as_u64().unwrap();
        // The per-epoch pad key is secret-derived, so the vectors no longer list it (§61.8); the
        // pairs below check it end to end.
        let k = pad_key(&secret, n);
        for pr in c["pairs"].as_array().unwrap() {
            let i = pr["i"].as_u64().unwrap() as u32;
            let (t, l) = pad_pair(&p, &k, i);
            assert_eq!((t, l), (h(&pr["tag"]), h(&pr["leaf"])), "n={n} i={i}");
        }
    }
}

#[test]
fn spec_formats_49_merkle_roots_and_proofs() {
    let v = vectors();
    for c in v["merkle"].as_array().unwrap() {
        let leaves = hs(&c["leaves"]);
        let root = merkle_root(&leaves).unwrap();
        assert_eq!(root, h(&c["root"]));
        for pr in c["proofs"].as_array().unwrap() {
            let i = pr["index"].as_u64().unwrap();
            assert!(
                verify_proof(
                    &root,
                    &leaves[i as usize],
                    i,
                    leaves.len() as u64,
                    &hs(&pr["proof"])
                ),
                "index {i}"
            );
        }
    }
}

#[test]
fn spec_formats_49_proof_checks() {
    let v = vectors();
    for c in v["proof_checks"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        // Malformed hashes in a vector are themselves an invalid proof.
        let parsed = (|| {
            Some((
                parse_hash(c["root"].as_str()?)?,
                parse_hash(c["leaf"].as_str()?)?,
                c["proof"]
                    .as_array()?
                    .iter()
                    .map(|x| parse_hash(x.as_str()?))
                    .collect::<Option<Vec<_>>>()?,
            ))
        })();
        let got = parsed.is_some_and(|(root, leaf, proof)| {
            verify_proof(
                &root,
                &leaf,
                c["index"].as_u64().unwrap(),
                c["leaf_count"].as_u64().unwrap(),
                &proof,
            )
        });
        assert_eq!(got, c["valid"].as_bool().unwrap(), "{name}");
    }
}

#[test]
fn spec_formats_49_buckets() {
    let v = vectors();
    for c in v["buckets"].as_array().unwrap() {
        let b: Vec<u32> = c["buckets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap() as u32)
            .collect();
        let got = bucket_for(&b, c["count"].as_u64().unwrap());
        assert_eq!(got.map(u64::from), c["bucket"].as_u64(), "{c}");
    }
}

#[test]
fn spec_formats_49_epoch_chain_leafsets_roots_and_anchor_hashes() {
    let v = vectors();
    let p = profile(&v);
    let ep = &v["epochs"];
    let secret = derived(&ep["padding_secret_label"]);
    let epoch_seconds = ep["epoch_seconds"].as_u64().unwrap() as u32;
    let buckets: Vec<u32> = ep["buckets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap() as u32)
        .collect();
    let streams = v["streams"].as_array().unwrap();
    let mut prev_anchor = [0u8; 32];
    for e in ep["chain"].as_array().unwrap() {
        let n = e["n"].as_u64().unwrap();
        let leaf_count = e["leaf_count"].as_u64().unwrap() as u32;
        // Real pairs: the referenced records' (tag, leaf); then padding pairs of n.
        let mut pairs: Vec<(H, H)> = e["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let rec = &streams[r["stream"].as_u64().unwrap() as usize]["records"]
                    [r["record"].as_u64().unwrap() as usize];
                (h(&rec["tag"]), h(&rec["leaf"]))
            })
            .collect();
        let real = pairs.len() as u32;
        assert_eq!(bucket_for(&buckets, u64::from(real)), Some(leaf_count));
        let k = pad_key(&secret, n);
        for i in 0..(leaf_count - real) {
            pairs.push(pad_pair(&p, &k, i));
        }
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        // Leaf-set file.
        let mut file = b"LSET".to_vec();
        file.push(1);
        file.extend(n.to_be_bytes());
        file.extend(leaf_count.to_be_bytes());
        file.extend(epoch_seconds.to_be_bytes());
        file.push(buckets.len() as u8);
        for b in &buckets {
            file.extend(b.to_be_bytes());
        }
        assert_eq!(
            file,
            parse_hex_bytes(e["leafset_header"].as_str().unwrap()).unwrap(),
            "header n={n}"
        );
        for (t, l) in &pairs {
            file.extend(t);
            file.extend(l);
        }
        assert_eq!(file.len() as u64, e["leafset_size"].as_u64().unwrap());
        assert_eq!(
            H::from(sha2::Sha256::digest(&file)),
            h(&e["leafset_sha256"])
        );
        let ls = LeafSet::parse(&file).unwrap();
        let root = ls.root().unwrap();
        assert_eq!(root, h(&e["epoch_root"]), "root n={n}");
        assert_eq!(h(&e["prev_anchor_hash"]), prev_anchor);
        let ah = anchor_hash(&prev_anchor, &root, n, leaf_count);
        assert_eq!(ah, h(&e["anchor_hash"]), "anchor hash n={n}");
        prev_anchor = ah;
        for pr in e["proofs"].as_array().unwrap() {
            let idx = pr["index"].as_u64().unwrap();
            assert_eq!(
                ls.pairs[idx as usize],
                (h(&pr["tag"]), h(&pr["leaf"])),
                "pair at index"
            );
            assert!(verify_proof(
                &root,
                &h(&pr["leaf"]),
                idx,
                u64::from(leaf_count),
                &hs(&pr["proof"])
            ));
        }
    }
}

#[test]
fn spec_formats_49_invalid_leafsets_are_refused() {
    let v = vectors();
    for c in v["leafset_invalid"].as_array().unwrap() {
        let f = parse_hex_bytes(c["file"].as_str().unwrap()).unwrap();
        assert!(LeafSet::parse(&f).is_err(), "{}", c["name"]);
    }
}

use sha2::Digest;

fn tagcommit() -> Value {
    serde_json::from_str(pb_formats::vectors::LEDGER_TAGCOMMIT).unwrap()
}

#[test]
fn spec_formats_49_3_tag_key_commitments_match_pb_ledger() {
    let v = tagcommit();
    assert_eq!(
        v["leaf_domain"].as_str().unwrap().as_bytes(),
        pb_formats::ledger::LEAF_DOMAIN
    );
    assert_eq!(
        v["tag_key_domain"].as_str().unwrap().as_bytes(),
        pb_formats::ledger::TAGKEY_DOMAIN
    );
    let hashes = v["hashes"].as_array().unwrap();
    assert!(!hashes.is_empty());
    for c in hashes {
        let key = derived(&c["tag_key_label"]);
        assert_eq!(
            tag_key_commitment(&Profile::V49, c["stream"].as_str().unwrap(), &key),
            h(&c["c"]),
            "{c}"
        );
    }
}

#[test]
fn spec_formats_49_tagcommit_epochs_and_tag_positions_match_pb_ledger() {
    let v = tagcommit();
    let mut prev = [0u8; 32];
    let mut sets = std::collections::BTreeMap::new();
    for e in v["epochs"].as_array().unwrap() {
        let file = parse_hex_bytes(e["leaf_set"].as_str().unwrap()).unwrap();
        let ls = LeafSet::parse(&file).unwrap();
        let n = e["n"].as_u64().unwrap();
        let count = e["leaf_count"].as_u64().unwrap() as u32;
        assert_eq!((ls.n, ls.pairs.len() as u32), (n, count));
        let root = ls.root().unwrap();
        assert_eq!(root, h(&e["epoch_root"]), "epoch {n}");
        let a = anchor_hash(&prev, &root, n, count);
        assert_eq!(a, h(&e["anchor_hash"]), "epoch {n}");
        prev = a;
        sets.insert(n, ls);
    }
    for t in v["tags"].as_array().unwrap() {
        let ls = &sets[&t["epoch"].as_u64().unwrap()];
        let i = t["index"].as_u64().unwrap() as usize;
        assert_eq!(ls.pairs[i].0, h(&t["tag"]), "{t}");
    }
}
