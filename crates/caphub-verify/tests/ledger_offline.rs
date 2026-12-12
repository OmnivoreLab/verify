//! The downloaded-stream directory (`caphub verify stream --dir`, FORMATS §49): overlapping pages,
//! another stream's pages, regular files only, size caps and epoch file names.

use std::path::{Path, PathBuf};

use caphub_verify::ledger::offline::{load, LoadError};
use serde_json::{json, Value};

const STREAM: &str = "tenant:aa";

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("caphub-offline-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("pages")).unwrap();
    std::fs::write(
        d.join("tag-key.json"),
        serde_json::to_vec(&json!({"stream": STREAM, "tag_key": format!("0x{}", "07".repeat(32))}))
            .unwrap(),
    )
    .unwrap();
    d
}

/// A served record (shape only; `load` does not verify).
fn rec(seq: u64, leaf: u8) -> Value {
    json!({"event": {"stream": STREAM, "n": seq}, "seq": seq, "prev": "0x00", "salt": "AA==",
           "tag": "0x01", "leaf": format!("0x{}", hex::encode([leaf; 32]))})
}

fn page(d: &Path, name: &str, stream: &str, head: u64, recs: Vec<Value>) {
    std::fs::write(
        d.join("pages").join(name),
        serde_json::to_vec(&json!({"stream": stream, "head": head, "records": recs})).unwrap(),
    )
    .unwrap();
}

#[test]
fn spec_formats_49_overlapping_identical_pages_are_merged_in_seq_order() {
    let d = tmp("overlap");
    page(&d, "2.json", STREAM, 4, vec![rec(3, 3), rec(4, 4)]);
    page(
        &d,
        "1.json",
        STREAM,
        3,
        vec![rec(2, 2), rec(1, 1), rec(3, 3)],
    );
    page(&d, "3.json", STREAM, 2, vec![rec(2, 2)]);
    let dl = load(&d).unwrap();
    assert_eq!(dl.stream, STREAM);
    assert_eq!(dl.tag_key, vec![7; 32]);
    assert_eq!(dl.head, 4, "the highest head served");
    assert_eq!(
        dl.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![1, 2, 3, 4]
    );
    assert!(dl.roots.is_empty() && dl.leafsets.is_empty());
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_two_different_records_at_one_seq_are_refused() {
    // Different leaf.
    let d = tmp("conflict-leaf");
    page(&d, "a.json", STREAM, 2, vec![rec(1, 1), rec(2, 2)]);
    page(&d, "b.json", STREAM, 2, vec![rec(2, 9)]);
    let e = load(&d).err().unwrap();
    // Served content that contradicts itself is a refusal, not an unreadable download.
    assert!(matches!(e, LoadError::Served(_)), "{e}");
    let e = e.to_string();
    assert!(e.contains("two different records served for seq 2"), "{e}");
    std::fs::remove_dir_all(d).unwrap();
    // Same leaf, different event.
    let d = tmp("conflict-event");
    let mut other = rec(2, 2);
    other["event"]["n"] = json!(99);
    page(&d, "a.json", STREAM, 2, vec![rec(1, 1), rec(2, 2)]);
    page(&d, "b.json", STREAM, 2, vec![other]);
    let e = load(&d).err().unwrap();
    // Served content that contradicts itself is a refusal, not an unreadable download.
    assert!(matches!(e, LoadError::Served(_)), "{e}");
    let e = e.to_string();
    assert!(e.contains("seq 2"), "{e}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_pages_of_another_stream_are_refused() {
    let d = tmp("other-stream");
    page(&d, "a.json", STREAM, 1, vec![rec(1, 1)]);
    page(&d, "b.json", "tenant:bb", 1, vec![rec(1, 1)]);
    let e = load(&d).err().unwrap();
    // Served content that contradicts itself is a refusal, not an unreadable download.
    assert!(matches!(e, LoadError::Served(_)), "{e}");
    let e = e.to_string();
    assert!(e.contains("page for another stream"), "{e}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_regular_files_only() {
    // A symlinked page.
    let d = tmp("symlink-page");
    page(&d, "a.json", STREAM, 1, vec![rec(1, 1)]);
    std::os::unix::fs::symlink(d.join("pages/a.json"), d.join("pages/b.json")).unwrap();
    assert!(load(&d)
        .err()
        .unwrap()
        .to_string()
        .contains("not a regular file"));
    std::fs::remove_dir_all(d).unwrap();
    // A symlinked tag-key file.
    let d = tmp("symlink-key");
    std::fs::rename(d.join("tag-key.json"), d.join("real.json")).unwrap();
    std::os::unix::fs::symlink(d.join("real.json"), d.join("tag-key.json")).unwrap();
    assert!(load(&d)
        .err()
        .unwrap()
        .to_string()
        .contains("not a regular file"));
    std::fs::remove_dir_all(d).unwrap();
    // A directory among the pages.
    let d = tmp("dir-page");
    std::fs::create_dir_all(d.join("pages/sub")).unwrap();
    assert!(load(&d)
        .err()
        .unwrap()
        .to_string()
        .contains("not a regular file"));
    std::fs::remove_dir_all(d).unwrap();
    // A symlinked leaf set.
    let d = tmp("symlink-lset");
    std::fs::create_dir_all(d.join("leafsets")).unwrap();
    std::fs::write(d.join("x"), b"LSET").unwrap();
    std::os::unix::fs::symlink(d.join("x"), d.join("leafsets/1.lset")).unwrap();
    assert!(matches!(load(&d).err().unwrap(), LoadError::Unreadable(_)));
    assert!(load(&d)
        .err()
        .unwrap()
        .to_string()
        .contains("not a regular file"));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_files_are_size_capped() {
    // Largest leaf set: 22-byte header, 255 buckets, 16384 pairs.
    let cap = 22 + 4 * 255 + 64 * 16_384;
    let d = tmp("lset-cap");
    std::fs::create_dir_all(d.join("leafsets")).unwrap();
    std::fs::write(d.join("leafsets/1.lset"), vec![0u8; cap]).unwrap();
    assert_eq!(load(&d).unwrap().leafsets[&1].len(), cap);
    std::fs::write(d.join("leafsets/1.lset"), vec![0u8; cap + 1]).unwrap();
    // Bigger than the format allows: malformed data the ledger served (a refusal).
    let e = load(&d).err().unwrap();
    assert!(matches!(e, LoadError::Served(_)), "{e}");
    assert!(e.to_string().contains("larger than"), "{e}");
    std::fs::remove_dir_all(d).unwrap();
    // tag-key.json over 1 MiB (valid JSON padded with whitespace).
    let d = tmp("key-cap");
    let mut big =
        serde_json::to_vec(&json!({"stream": STREAM, "tag_key": format!("0x{}", "07".repeat(32))}))
            .unwrap();
    big.resize((1 << 20) + 1, b' ');
    std::fs::write(d.join("tag-key.json"), big).unwrap();
    let e = load(&d).err().unwrap();
    assert!(matches!(e, LoadError::Served(_)), "{e}");
    assert!(e.to_string().contains("larger than"), "{e}");
    std::fs::remove_dir_all(d).unwrap();
    // A page over our own 64 MiB limit is a local resource limit (could not run), not a refusal.
    let d = tmp("page-cap");
    std::fs::create_dir_all(d.join("pages")).unwrap();
    let f = std::fs::File::create(d.join("pages/a.json")).unwrap();
    f.set_len((64 << 20) + 1).unwrap();
    let e = load(&d).err().unwrap();
    assert!(matches!(e, LoadError::Unreadable(_)), "{e}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_epoch_file_names_are_positive_numbers() {
    for (sub, name) in [
        ("roots", "0.root.json"),
        ("roots", "x.root.json"),
        ("roots", "1.json"),
        ("roots", "-1.root.json"),
        ("roots", "1.root.json.bak"),
        ("roots", "+1.root.json"),
        ("roots", "01.root.json"),
        ("leafsets", "01.lset"),
        ("leafsets", "0.lset"),
        ("leafsets", "one.lset"),
        ("leafsets", "1.lset.tmp"),
    ] {
        let d = tmp("names");
        std::fs::create_dir_all(d.join(sub)).unwrap();
        std::fs::write(d.join(sub).join(name), b"{}").unwrap();
        let e = load(&d)
            .err()
            .unwrap_or_else(|| panic!("{sub}/{name} accepted"));
        assert!(
            e.to_string().contains("expected <epoch>"),
            "{sub}/{name}: {e}"
        );
        std::fs::remove_dir_all(d).unwrap();
    }
}

#[test]
fn spec_formats_49_tag_key_file_is_strict() {
    for body in [
        json!({"stream": STREAM, "tag_key": "07".repeat(32)}),
        json!({"stream": STREAM, "tag_key": "0xzz"}),
        json!({"stream": STREAM, "tag_key": format!("0x{}", "07".repeat(32)), "extra": 1}),
        json!({"tag_key": format!("0x{}", "07".repeat(32))}),
    ] {
        let d = tmp("tagkey");
        std::fs::write(d.join("tag-key.json"), serde_json::to_vec(&body).unwrap()).unwrap();
        assert!(load(&d).is_err(), "{body}");
        std::fs::remove_dir_all(d).unwrap();
    }
    // Missing altogether.
    let d = tmp("tagkey-missing");
    std::fs::remove_file(d.join("tag-key.json")).unwrap();
    assert!(load(&d).is_err());
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_copies_differing_in_any_served_field_conflict() {
    for (field, value) in [
        ("epoch", json!(2)),
        ("index", json!(5)),
        ("proof", json!(["0x00"])),
        ("event_jcs_b64u", json!("e30")),
        ("salt", json!("AQ==")),
        ("anchor", json!({"chain_id": 1, "tx": "0xabc"})),
    ] {
        let d = tmp("conflict-field");
        let mut other = rec(2, 2);
        other[field] = value;
        page(&d, "a.json", STREAM, 2, vec![rec(1, 1), rec(2, 2)]);
        page(&d, "b.json", STREAM, 2, vec![other]);
        let e = load(&d).err().unwrap_or_else(|| panic!("{field} accepted"));
        assert!(matches!(e, LoadError::Served(_)), "{field}: {e}");
        assert!(e.to_string().contains("seq 2"), "{field}: {e}");
        std::fs::remove_dir_all(d).unwrap();
    }
}

#[test]
fn spec_formats_49_download_directories_are_not_symlinks() {
    let d = tmp("symlink-dir");
    let real = d.join("real-pages");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::remove_dir(d.join("pages")).unwrap();
    std::os::unix::fs::symlink(&real, d.join("pages")).unwrap();
    assert!(load(&d).is_err());
    // The download directory itself.
    let link = std::env::temp_dir().join(format!("caphub-offline-link-{}", std::process::id()));
    let _ = std::fs::remove_file(&link);
    std::fs::remove_file(d.join("pages")).unwrap();
    std::os::unix::fs::symlink(&d, &link).unwrap();
    assert!(load(&link).is_err());
    std::fs::remove_file(link).unwrap();
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_at_most_4096_files_per_directory() {
    let d = tmp("many-files");
    for i in 0..4096 {
        page(&d, &format!("{i:05}.json"), STREAM, 0, vec![]);
    }
    assert_eq!(load(&d).unwrap().records.len(), 0);
    page(&d, "99999.json", STREAM, 0, vec![]);
    let e = load(&d).err().unwrap();
    // A local limit on the download, not something the ledger served.
    assert!(matches!(e, LoadError::Unreadable(_)), "{e}");
    let e = e.to_string();
    assert!(e.contains("more than 4096 files"), "{e}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_served_pages_and_records_refuse_unknown_fields() {
    // An unknown record field and an unknown page field are malformed served data.
    let d = tmp("unknown-record");
    let mut r = rec(1, 1);
    r["anchored"] = json!(true);
    page(&d, "a.json", STREAM, 1, vec![r]);
    let e = load(&d).err().unwrap();
    assert!(matches!(e, LoadError::Served(_)), "{e}");
    std::fs::remove_dir_all(d).unwrap();
    let d = tmp("unknown-page");
    std::fs::write(
        d.join("pages/a.json"),
        serde_json::to_vec(
            &json!({"stream": STREAM, "head": 1, "records": [rec(1, 1)], "next": "x"}),
        )
        .unwrap(),
    )
    .unwrap();
    let e = load(&d).err().unwrap();
    assert!(matches!(e, LoadError::Served(_)), "{e}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn spec_formats_49_anchor_block_is_accepted_and_compared_between_copies() {
    // The same anchor on both copies: one record. Differing anchors: conflicting answers.
    let anchor = json!({"chain_id": 1, "tx": "0xabc"});
    let d = tmp("anchor-same");
    let mut a = rec(2, 2);
    a["anchor"] = anchor.clone();
    page(&d, "a.json", STREAM, 2, vec![rec(1, 1), a.clone()]);
    page(&d, "b.json", STREAM, 2, vec![a.clone()]);
    let dl = load(&d).unwrap();
    assert_eq!(dl.records.len(), 2);
    assert!(dl.records[1].anchor.is_some());
    std::fs::remove_dir_all(d).unwrap();
    let d = tmp("anchor-differs");
    let mut b = a.clone();
    b["anchor"]["tx"] = json!("0xdef");
    page(&d, "a.json", STREAM, 2, vec![rec(1, 1), a]);
    page(&d, "b.json", STREAM, 2, vec![b]);
    let e = load(&d).err().unwrap();
    assert!(matches!(e, LoadError::Served(_)), "{e}");
    assert!(e.to_string().contains("seq 2"), "{e}");
    std::fs::remove_dir_all(d).unwrap();
}
