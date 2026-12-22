//! pb-releaselog's release-log scenarios (a copy of signing-box 397054b3
//! crates/pb-releaselog/tests/vectors/spec, PR #4; sources and sha256s in vectors/spec.SOURCE.txt)
//! run through the `caphub verify release` binary: each scenario becomes a bucket mirror (S3
//! checksums, rows in S3 order with each key's newest version first, delete markers; an
//! unfetchable object gets a wrong checksum, which a reader must treat as unfetchable).

use std::path::Path;
use std::process::Command;

use caphub_verify::source::s3_checksum_sha256;
use pb_formats::common::B64u;
use serde_json::{json, Value};

/// Writes the mirror; returns nothing (the scenario carries the trust root).
fn write_mirror(dir: &Path, s: &Value) {
    std::fs::create_dir_all(dir.join("entries")).unwrap();
    std::fs::create_dir_all(dir.join("versions")).unwrap();
    let mut index = Vec::new();
    for (oi, o) in s["objects"].as_array().unwrap().iter().enumerate() {
        let key = o["key"].as_str().unwrap();
        let at = o["s3_stored_at"].as_i64().unwrap();
        let fetchable = o["fetchable"].as_bool().unwrap();
        let versions: Vec<Vec<u8>> = o["versions_b64u"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| B64u(v.as_str().unwrap().into()).decode().unwrap())
            .collect();
        // S3 listing order: a key's newest row first, so its oldest version comes last.
        if o["delete_marker"].as_bool().unwrap() {
            index.push(json!({"key": key, "stored_at": at + 1000, "is_delete_marker": true}));
        }
        for (i, b) in versions.iter().enumerate().rev() {
            // The vector's checksum class (default ok): missing = no full-object checksum (a
            // no-op), mismatch or not fetchable = a checksum of other bytes (a pause).
            let class = o.get("checksum").and_then(|c| c.as_str()).unwrap_or("ok");
            let (sum, ty) = match (class, fetchable) {
                ("missing", _) => (None, None),
                ("ok", true) => (Some(s3_checksum_sha256(b)), Some("FULL_OBJECT")),
                _ => (
                    Some(s3_checksum_sha256(b"not these bytes")),
                    Some("FULL_OBJECT"),
                ),
            };
            if versions.len() == 1 {
                std::fs::write(dir.join(key), b).unwrap();
                index.push(json!({"key": key, "stored_at": at, "checksum_sha256": sum, "checksum_type": ty}));
            } else {
                let vid = format!("v{oi}-{i}");
                std::fs::write(dir.join("versions").join(&vid), b).unwrap();
                index.push(json!({"key": key, "stored_at": at + i as i64, "version_id": vid, "checksum_sha256": sum, "checksum_type": ty}));
            }
        }
    }
    std::fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
}

#[test]
fn spec_formats_24_spec_tests_scenarios_through_verify_release() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/spec");
    let mut bad = Vec::new();
    let mut n = 0;
    for f in std::fs::read_dir(dir).unwrap() {
        let s: Value = serde_json::from_slice(&std::fs::read(f.unwrap().path()).unwrap()).unwrap();
        let name = s["name"].as_str().unwrap();
        let tmp = std::env::temp_dir().join(format!("caphub-spec-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        write_mirror(&tmp, &s);
        let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
            .args(["verify", "release", "--json", "--mirror"])
            .arg(&tmp)
            .args(["--trust-root", s["trust_root"].as_str().unwrap()])
            .output()
            .unwrap();
        let code = o.status.code().unwrap();
        let effects = s["expected"]["effects"].as_array().unwrap();
        let want_noop: Vec<u64> = effects
            .iter()
            .filter(|e| e[1] == "no_op")
            .map(|e| e[0].as_u64().unwrap())
            .collect();
        let want_applied = effects.iter().filter(|e| e[1] == "applied").count() as u64;
        let verdict = if !s["expected"]["paused_at"].is_null() {
            (code == 2)
                .then_some(())
                .ok_or(format!("expected a pause (exit 2), got {code}"))
        } else if want_applied == 0 {
            // No valid entry 1 (genesis scenarios): verify refuses outright, exit 1, and names every
            // object it ignored (each one a no-op of the vector).
            let err = String::from_utf8_lossy(&o.stderr);
            let mut errs = Vec::new();
            if code != 1 || !err.contains("nothing is trusted") {
                errs.push(format!(
                    "expected the refusal (exit 1, nothing is trusted), got {code}: {err}"
                ));
            }
            for k in &want_noop {
                if !err.contains(&format!("ALARM: key {k} ignored")) {
                    errs.push(format!("key {k} not reported as ignored: {err}"));
                }
            }
            if errs.is_empty() {
                Ok(())
            } else {
                Err(errs.join("; "))
            }
        } else if code != 0 && code != 3 && code != 5 {
            Err(format!(
                "exit {code}: {}",
                String::from_utf8_lossy(&o.stderr)
            ))
        } else {
            let rep: Value = serde_json::from_slice(&o.stdout).unwrap();
            let mut got_noop: Vec<u64> = rep["alarms"]
                .as_array()
                .unwrap()
                .iter()
                // Every no-op kind: junk, a signed entry refused on content, a fork.
                .filter(|a| {
                    [
                        "ignored",
                        "signed_refused",
                        "equivocation",
                        "single_signer_fork",
                        // Signed by one key in force, in a format this build cannot read.
                        "unreadable_signed",
                    ]
                    .iter()
                    .any(|k| a["kind"] == *k)
                })
                .map(|a| a["key"].as_u64().unwrap())
                .collect();
            got_noop.dedup();
            let mut errs = Vec::new();
            if got_noop != want_noop {
                errs.push(format!("no_op keys {got_noop:?}, want {want_noop:?}"));
            }
            if rep["head_seq"].as_u64() != Some(want_applied) {
                errs.push(format!(
                    "valid entries {}, want {want_applied}",
                    rep["head_seq"]
                ));
            }
            if rep["keys_read"].as_u64() != Some(effects.len() as u64) {
                errs.push(format!(
                    "keys read {}, want {}",
                    rep["keys_read"],
                    effects.len()
                ));
            }
            if errs.is_empty() {
                Ok(())
            } else {
                Err(errs.join("; "))
            }
        };
        if let Err(e) = verdict {
            bad.push(format!("{name}: {e}"));
        }
        std::fs::remove_dir_all(&tmp).unwrap();
        n += 1;
    }
    // The 49 scenarios of vectors/spec.SOURCE.txt (signing-box 397054b3).
    assert_eq!(n, 49);
    assert!(
        bad.is_empty(),
        "{} scenario(s) differ:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

/// PERMANENT NEGATIVE (signing-box #4): an old contracts-v0.10 scenario whose box releases
/// carry no box_config_sha256/box_main (valid before #4) has every such release refused past the
/// log's ceiling (0 here): the scenario's old expectation no longer holds and verify names the ceiling.
#[test]
fn spec_formats_71_205_pre_box_fields_scenario_is_refused() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/spec-pre-box-fields/activation_rules.json"
    );
    let s: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    let tmp = std::env::temp_dir().join(format!("caphub-spec-pre205-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    write_mirror(&tmp, &s);
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args(["verify", "release", "--mirror"])
        .arg(&tmp)
        .args(["--trust-root", s["trust_root"].as_str().unwrap()])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    assert_ne!(o.status.code(), Some(0), "{out}");
    assert!(
        out.contains("lacks box_config_sha256 and box_main")
            && out.contains("past this log's ceiling"),
        "{out}"
    );
    std::fs::remove_dir_all(&tmp).unwrap();
}
