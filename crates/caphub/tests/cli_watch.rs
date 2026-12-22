//! `caphub watch once` on a CloudTrail directory: digests are checked first, and events
//! are judged ONLY from log files a verified digest lists with a matching hash (ALARMS.md "Reader
//! requirement"). Digests are signed here with an Ed25519 key, the aws-gate algorithm the
//! library accepts; the release log is the frozen public `dev` log.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const ACCT: &str = "009642156437";
const BUCKET: &str = "example-trail";
/// 2026-12-09T10:00:00Z.
const T0: i64 = 1_796_810_400_000;
const H: i64 = 3_600_000;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("caphub-watch-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn gz(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn write(root: &Path, key: &str, bytes: &[u8]) {
    let p = root.join(key);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

fn event(id: &str, source: &str, name: &str, at: i64) -> Value {
    json!({
        "eventVersion": "1.09", "eventID": id, "eventTime": iso(at),
        "eventSource": source, "eventName": name, "requestID": format!("r-{id}"),
        "userIdentity": {"type": "AssumedRole", "arn": format!("arn:aws:sts::{ACCT}:assumed-role/x/y"), "accountId": ACCT},
        "recipientAccountId": ACCT,
    })
}

fn iso(ms: i64) -> String {
    // 2026-12-09 only (the tests stay inside that day).
    let s = (ms - 1_796_774_400_000) / 1000;
    format!(
        "2026-12-09T{:02}:{:02}:{:02}Z",
        s / 3600,
        (s / 60) % 60,
        s % 60
    )
}

fn log_key(minute: i64) -> String {
    format!(
        "AWSLogs/{ACCT}/CloudTrail/eu-central-1/2026/12/09/{ACCT}_CloudTrail_eu-central-1_20261209T10{minute:02}Z_x{minute}.json.gz"
    )
}

struct Fixture {
    dir: PathBuf,
    trail: PathBuf,
    /// The digest signing key (keys.json holds its public half as fingerprint "fp").
    kp: Ed25519KeyPair,
}

/// A trail with one digested log (a StopLogging) and, optionally, a log no digest lists (an
/// UpdateTrail that must never be judged); `tamper` breaks the digest's signature.
fn fixture(name: &str, rogue: bool, tamper: bool) -> Fixture {
    fixture_with(name, rogue, tamper, vec![])
}

/// As [`fixture`], with `extra` records in the digested log.
fn fixture_with(name: &str, rogue: bool, tamper: bool, extra: Vec<Value>) -> Fixture {
    let dir = tmp(name);
    let trail = dir.join("trail");
    let kp = Ed25519KeyPair::from_pkcs8(
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    // Log 1, listed in the digest.
    let mut recs = vec![event(
        "e1",
        "cloudtrail.amazonaws.com",
        "StopLogging",
        T0 + 300_000,
    )];
    recs.extend(extra);
    let log1 = serde_json::to_vec(&json!({ "Records": recs })).unwrap();
    write(&trail, &log_key(5), &gz(&log1));
    // Log 2, in no digest.
    if rogue {
        let log2 = serde_json::to_vec(&json!({"Records": [event("e2", "cloudtrail.amazonaws.com", "UpdateTrail", T0 + 600_000)]})).unwrap();
        write(&trail, &log_key(10), &gz(&log2));
    }
    let dkey = format!("AWSLogs/{ACCT}/CloudTrail-Digest/eu-central-1/2026/12/09/{ACCT}_CloudTrail-Digest_eu-central-1_x_20261209T110000Z.json.gz");
    let body = serde_json::to_vec(&json!({
        "digestStartTime": iso(T0), "digestEndTime": iso(T0 + H),
        "digestS3Bucket": BUCKET, "digestS3Object": dkey,
        "previousDigestS3Object": null, "previousDigestSignature": null,
        "digestPublicKeyFingerprint": "fp",
        "logFiles": [{"s3Object": log_key(5), "hashValue": hex::encode(Sha256::digest(&log1))}],
    }))
    .unwrap();
    let msg = caphub_watch::digest::string_to_sign(&iso(T0 + H), BUCKET, &dkey, &body, None);
    let mut sig = hex::encode(kp.sign(msg.as_bytes()).as_ref());
    if tamper {
        sig.replace_range(0..2, if &sig[0..2] == "00" { "11" } else { "00" });
    }
    write(&trail, &dkey, &gz(&body));
    write(
        &trail,
        &format!("{dkey}.meta.json"),
        &serde_json::to_vec(&json!({"signature": sig, "signature-algorithm": "Ed25519"})).unwrap(),
    );
    std::fs::write(
        dir.join("keys.json"),
        serde_json::to_vec(&json!({"fp": {"alg": "Ed25519", "key_b64": base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref())}})).unwrap(),
    )
    .unwrap();
    // The real box-config (signing-box release/box-config.dev.json, the bytes baked into
    // release 13): the watcher refuses any other.
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/box-config.dev.json"),
        dir.join("box-config.json"),
    )
    .unwrap();
    std::fs::write(
        dir.join("watch.json"),
        serde_json::to_vec(
            &json!({"v": 1, "log": "dev", "deployer_arns": [], "digest_slack_ms": 900_000}),
        )
        .unwrap(),
    )
    .unwrap();
    Fixture { dir, trail, kp }
}

/// `watch once` on the fixture. Without --ledger-url in `extra` it passes --no-ledger-leg (these
/// tests judge the CloudTrail part); `watch_raw` passes exactly `extra`.
fn watch(f: &Fixture, extra: &[&str]) -> (i32, Vec<Value>, String) {
    let mut e = extra.to_vec();
    if !e.contains(&"--ledger-url") {
        e.push("--no-ledger-leg");
    }
    watch_raw(f, &e)
}

fn watch_raw(f: &Fixture, extra: &[&str]) -> (i32, Vec<Value>, String) {
    let mirror = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/dev-releaselog");
    let now = (T0 + H + 1_800_000).to_string();
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args(["watch", "once", "--mirror"])
        .arg(&mirror)
        .arg("--box-config")
        .arg(f.dir.join("box-config.json"))
        .arg("--watch-config")
        .arg(f.dir.join("watch.json"))
        .arg("--trail")
        .arg(&f.trail)
        .args(["--trail-bucket", BUCKET, "--digest-keys"])
        .arg(f.dir.join("keys.json"))
        .args(["--now-ms", &now])
        .args(extra)
        .output()
        .unwrap();
    let lines = String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (
        o.status.code().unwrap(),
        lines,
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn summary(lines: &[Value]) -> &Value {
    &lines.last().unwrap()["summary"]
}

#[test]
fn verified_logs_are_judged_unlisted_ones_only_alarm() {
    let f = fixture("ok", true, false);
    let (code, lines, err) = watch(&f, &[]);
    assert_eq!(code, 3, "{lines:?}\n{err}");
    let alarms = &lines[..lines.len() - 1];
    // StopLogging in the digested log: W-AWS-9 for its event.
    assert!(
        alarms
            .iter()
            .any(|a| a["id"] == "W-AWS-9" && a["subject"] == "event e1"),
        "{alarms:?}"
    );
    // The log in no digest: W-AWS-9, and its UpdateTrail is never judged.
    assert!(
        alarms.iter().any(|a| a["id"] == "W-AWS-9"
            && a["detail"]
                .as_str()
                .unwrap()
                .contains("delivered but in no digest")),
        "{alarms:?}"
    );
    assert!(
        !alarms.iter().any(|a| a["subject"] == "event e2"),
        "{alarms:?}"
    );
    let s = summary(&lines);
    assert_eq!(s["events_judged"], 1);
    assert_eq!(s["log_files"], 2);
    assert_eq!(s["log_files_verified"], 1);
    assert!(
        s["kms"]["status"]
            .to_string()
            .contains("disabled by --no-ledger-leg"),
        "{s}"
    );
    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn a_digest_that_does_not_verify_vouches_for_nothing() {
    let f = fixture("tampered", false, true);
    let (code, lines, err) = watch(&f, &[]);
    assert_eq!(code, 3, "{lines:?}\n{err}");
    let alarms = &lines[..lines.len() - 1];
    assert!(
        alarms
            .iter()
            .any(|a| a["id"] == "W-AWS-9" && a["subject"].as_str().unwrap().starts_with("digest ")),
        "{alarms:?}"
    );
    // Its log's StopLogging is not judged: nothing vouches for that file.
    assert!(
        !alarms.iter().any(|a| a["subject"] == "event e1"),
        "{alarms:?}"
    );
    assert_eq!(summary(&lines)["events_judged"], 0);
    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn watch_refuses_to_run_without_a_built_in_log_or_with_mismatched_configs() {
    let f = fixture("prod", false, false);
    let (code, _, err) = watch(&f, &["--log", "prod"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("prod"), "{err}");
    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn a_huge_digest_slack_is_refused_not_a_silent_blind_spot() {
    let f = fixture("slack", false, false);
    std::fs::write(
        f.dir.join("watch.json"),
        serde_json::to_vec(
            &json!({"v": 1, "log": "dev", "deployer_arns": [], "digest_slack_ms": i64::MAX}),
        )
        .unwrap(),
    )
    .unwrap();
    let (code, _, err) = watch(&f, &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("digest_slack_ms"), "{err}");
    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn an_edited_box_config_is_refused_not_used() {
    // One byte changed: it no longer matches the box-config the activated release was built with,
    // so the watcher will not judge the account with it (fails closed, exit 2).
    let f = fixture("boxcfg", false, false);
    let p = f.dir.join("box-config.json");
    let edited = std::fs::read_to_string(&p).unwrap().replacen(
        "caphub-dev-key-admin",
        "caphub-dev-key-admim",
        1,
    );
    std::fs::write(&p, edited).unwrap();
    let (code, _, err) = watch(&f, &[]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("box-config sha256"), "{err}");
    std::fs::remove_dir_all(&f.dir).unwrap();
}

#[test]
fn an_s3_trail_of_another_account_is_refused() {
    // A validly signed trail of some other account in a shared bucket must not replace the
    // watched one: the prefix is exactly AWSLogs/<box-config account>/CloudTrail/<region>/.
    let f = fixture("otheracct", false, false);
    let mirror = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/dev-releaselog");
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args(["watch", "once", "--mirror"])
        .arg(&mirror)
        .arg("--box-config")
        .arg(f.dir.join("box-config.json"))
        .arg("--watch-config")
        .arg(f.dir.join("watch.json"))
        .args([
            "--trail",
            "s3://shared-trail/AWSLogs/111111111111/CloudTrail/eu-central-1/",
        ])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(
        err.contains("AWSLogs/009642156437/CloudTrail/eu-central-1/"),
        "{err}"
    );
    std::fs::remove_dir_all(&f.dir).unwrap();
}

/// A KMS part that cannot even start (incomplete ledger flags) keeps the CloudTrail alarms and
/// exits 2. (An error part-way through the ledger read is tested on a fake ledger in
/// watch_kms::ledger_tests.)
#[test]
fn a_kms_part_that_cannot_start_keeps_cloudtrail_alarms_and_exits_2() {
    let f = fixture("kmsfail", true, false);
    let (code, lines, err) = watch(
        &f,
        &["--ledger-url", "https://watch.ledger.example.invalid:8446"],
    );
    assert_eq!(code, 2, "{lines:?}\n{err}");
    let alarms = &lines[..lines.len() - 1];
    assert!(
        alarms
            .iter()
            .any(|a| a["id"] == "W-AWS-9" && a["subject"] == "event e1"),
        "{alarms:?}"
    );
    let s = summary(&lines);
    assert!(
        s["kms"]["status"].to_string().contains("could not run"),
        "{s}"
    );
    assert!(s["not_run"].to_string().contains("could not run"), "{s}");
    std::fs::remove_dir_all(&f.dir).unwrap();
}

// ------------------------------------------------- sealing keys

const P669: &str = "669ca086037171743d0d74f5ef8fca4d3ad3ebdcd1602ed1a4be1f00784b7da3882e484f588ba44fc5b2ec404669f914";
const P850: &str = "85013344d4175297344f976b092fc3bc6f5fa40a2aa3f4849a38b41b186f9bae42f7b3259313089d9a4871c94b766d7a";
const PFC: &str = "fc4e8835cf101b96769e80d34eaa561eb0299628d20e1537a73092e451bb479b30eebbaab950f8395b450804e9d4273d";
const P79: &str = "79b3bef4a175ad31fd3f2a0611f438f68dd57cdf1b4780d485eee95132eeca50296a6bdf7cf797607e20b792bbda7b90";

fn key_arn(id: &str) -> String {
    format!("arn:aws:kms:eu-central-1:{ACCT}:key/{id}")
}

/// A KMS record by the key-admin role (box-config `aws.key_admin_role_arn`) at `time`.
fn by_key_admin(id: &str, name: &str, time: &str, extra: Value) -> Value {
    let mut r = json!({
        "eventVersion": "1.09", "eventID": id, "eventTime": time,
        "eventSource": "kms.amazonaws.com", "eventName": name, "requestID": format!("r-{id}"),
        "awsRegion": "eu-central-1", "recipientAccountId": ACCT,
        "userIdentity": {"type": "AssumedRole", "accountId": ACCT,
            "arn": format!("arn:aws:sts::{ACCT}:assumed-role/caphub-dev-key-admin/runbook")},
    });
    for (k, v) in extra.as_object().unwrap() {
        r[k] = v.clone();
    }
    r
}

/// CreateKey `kid` + CreateAlias `alias/pb/sealing/<pcr0>` → `kid`, by key-admin.
fn sealing_pair(kid: &str, pcr0: &str, time: &str) -> Vec<Value> {
    vec![
        by_key_admin(
            &format!("ck-{kid}"),
            "CreateKey",
            time,
            json!({"responseElements": {"keyMetadata": {"keyId": kid, "arn": key_arn(kid)}}}),
        ),
        by_key_admin(
            &format!("ca-{kid}"),
            "CreateAlias",
            time,
            json!({"requestParameters": {"aliasName": format!("alias/pb/sealing/{pcr0}"), "targetKeyId": kid}}),
        ),
    ]
}

/// One historic day under `root`: a log with `recs` and a digest for it signed with `kp`
/// (`tamper` breaks the signature). `ymd` like "2026/12/08".
fn historic_day(root: &Path, kp: &Ed25519KeyPair, ymd: &str, recs: Vec<Value>, tamper: bool) {
    let compact = ymd.replace('/', "");
    let day = ymd.replace('/', "-");
    let log_key = format!(
        "AWSLogs/{ACCT}/CloudTrail/eu-central-1/{ymd}/{ACCT}_CloudTrail_eu-central-1_{compact}T0905Z_h.json.gz"
    );
    let log = serde_json::to_vec(&json!({ "Records": recs })).unwrap();
    write(root, &log_key, &gz(&log));
    let dkey = format!(
        "AWSLogs/{ACCT}/CloudTrail-Digest/eu-central-1/{ymd}/{ACCT}_CloudTrail-Digest_eu-central-1_x_{compact}T100000Z.json.gz"
    );
    let end = format!("{day}T10:00:00Z");
    let body = serde_json::to_vec(&json!({
        "digestStartTime": format!("{day}T09:00:00Z"), "digestEndTime": end,
        "digestS3Bucket": BUCKET, "digestS3Object": dkey,
        "previousDigestS3Object": null, "previousDigestSignature": null,
        "digestPublicKeyFingerprint": "fp",
        "logFiles": [{"s3Object": log_key, "hashValue": hex::encode(Sha256::digest(&log))}],
    }))
    .unwrap();
    let msg = caphub_watch::digest::string_to_sign(&end, BUCKET, &dkey, &body, None);
    let mut sig = hex::encode(kp.sign(msg.as_bytes()).as_ref());
    if tamper {
        sig.replace_range(0..2, if &sig[0..2] == "00" { "11" } else { "00" });
    }
    write(root, &dkey, &gz(&body));
    write(
        root,
        &format!("{dkey}.meta.json"),
        &serde_json::to_vec(&json!({"signature": sig, "signature-algorithm": "Ed25519"})).unwrap(),
    );
}

/// The whole path end to end, on the frozen `dev` log (activations 669ca086 at seq 4, 85013344 at
/// 7, fc4e8835 at 11, 79b3bef4 at 15; only 79b3bef4 still live):
/// - 669ca086 was activated before the trail began: listed "unresolvable (pre-trail)";
/// - 79b3bef4 and fc4e8835 resolve from a signature-valid historic day; 79b3bef4's CreateAlias is
///   also in the window (the same eventID): a duplicate, never a "second CreateAlias";
/// - 85013344's only evidence is in a historic day whose digest signature is broken: refused
///   (W-AWS-9), so it stays unresolved and its checks partial;
/// - in the window, a CreateGrant on 79b3bef4's key (W-AWS-15 → HALT BoxVersion) and a DisableKey
///   on switched-off fc4e8835's key (W-AWS-15, ALARM only). The run halts (exit 1) even though
///   the KMS part itself cannot start here.
#[test]
fn sealing_keys_resolve_from_the_historic_trail_and_w_aws_15_judges_the_window() {
    let hist_79 = sealing_pair("k79", P79, "2026-12-08T09:01:00Z");
    let window = vec![
        hist_79[1].clone(),
        {
            let mut g = event("g1", "kms.amazonaws.com", "CreateGrant", T0 + 310_000);
            g["requestParameters"] = json!({"keyId": key_arn("k79")});
            g["errorCode"] = json!("AccessDenied");
            g
        },
        {
            let mut d = event("d1", "kms.amazonaws.com", "DisableKey", T0 + 320_000);
            d["requestParameters"] = json!({"keyId": "kfc"});
            d
        },
    ];
    let f = fixture_with("sealing", false, false, window);
    let hist = f.dir.join("history");
    let mut ok = hist_79;
    ok.extend(sealing_pair("kfc", PFC, "2026-12-08T09:02:00Z"));
    historic_day(&hist, &f.kp, "2026/12/08", ok, false);
    historic_day(
        &hist,
        &f.kp,
        "2026/12/07",
        sealing_pair("k85", P850, "2026-12-07T09:01:00Z"),
        true,
    );
    // The trail began after 669ca086's activation (stored_at 1796789654000).
    std::fs::write(
        f.dir.join("watch.json"),
        serde_json::to_vec(&json!({"v": 1, "log": "dev", "deployer_arns": [],
            "digest_slack_ms": 900_000, "trail_began_ms": 1_796_790_000_000_i64}))
        .unwrap(),
    )
    .unwrap();
    let (code, lines, err) = watch(
        &f,
        &[
            "--trail-history",
            hist.to_str().unwrap(),
            "--ledger-url",
            "https://watch.ledger.example.invalid:8446",
        ],
    );
    let alarms = &lines[..lines.len() - 1];
    let s = summary(&lines);
    assert_eq!(code, 1, "{alarms:?}\n{s}\n{err}");
    let w15: Vec<&Value> = alarms.iter().filter(|a| a["id"] == "W-AWS-15").collect();
    assert_eq!(w15.len(), 2, "{alarms:?}");
    let grant = w15.iter().find(|a| a["subject"] == "event g1").unwrap();
    assert!(grant["halt"].to_string().contains(P79), "{grant}");
    assert!(
        grant["detail"].to_string().contains("denied attempt"),
        "{grant}"
    );
    let disable = w15.iter().find(|a| a["subject"] == "event d1").unwrap();
    assert!(
        disable["halt"].is_null(),
        "switched off: alarm only: {disable}"
    );
    // No duplicate counted as a second CreateAlias; the window's own W-AWS-3 (any alias change)
    // still reports it, without a halt.
    assert!(
        !alarms
            .iter()
            .any(|a| a["id"] == "W-AWS-3" && !a["halt"].is_null()),
        "{alarms:?}"
    );
    // The tampered historic digest is refused and vouches for nothing.
    assert!(
        alarms
            .iter()
            .any(|a| a["id"] == "W-AWS-9" && a["subject"].to_string().contains("2026/12/07")),
        "{alarms:?}"
    );
    let nr = s["not_run"].to_string();
    assert!(
        nr.contains(&format!("sealing key of {P669}: unresolvable (pre-trail)")),
        "{nr}"
    );
    assert!(
        nr.contains(&format!("sealing key of {P850} unresolved")),
        "{nr}"
    );
    assert!(!nr.contains(&format!("sealing key of {P79}")), "{nr}");
    assert!(!nr.contains(&format!("sealing key of {PFC}")), "{nr}");
    assert!(s["ran"].to_string().contains("W-AWS-15"), "{s}");
    // The live version (79b3bef4) resolved and the unresolved ones are switched off: no
    // coverage gap (amendment, negative case).
    assert!(
        !alarms.iter().any(|a| a["id"] == "W-AWS-15-UNCOVERED"),
        "{alarms:?}"
    );
    std::fs::remove_dir_all(&f.dir).unwrap();
}

/// Without --ledger-url no historic day is read and W-AWS-15 is named as not run.
#[test]
fn without_the_kms_part_sealing_resolution_is_named_not_run() {
    let f = fixture("nosealing", false, false);
    let (_, lines, _) = watch(&f, &[]);
    let s = summary(&lines);
    assert!(s["not_run"].to_string().contains("W-AWS-15"), "{s}");
    assert!(!s["ran"].to_string().contains("W-AWS-15"), "{s}");
    std::fs::remove_dir_all(&f.dir).unwrap();
}

/// A historic day whose valid digest lists a log file that is not there (or was replaced) is
/// W-AWS-9: evidence for a sealing alias can never vanish silently. A trail start in the future
/// is refused (it would make every version "pre-trail").
#[test]
fn a_missing_or_replaced_historic_log_alarms_and_a_future_trail_start_is_refused() {
    let f = fixture("histmissing", false, false);
    let hist = f.dir.join("history");
    historic_day(
        &hist,
        &f.kp,
        "2026/12/08",
        sealing_pair("k79", P79, "2026-12-08T09:01:00Z"),
        false,
    );
    let log = hist.join(format!(
        "AWSLogs/{ACCT}/CloudTrail/eu-central-1/2026/12/08/{ACCT}_CloudTrail_eu-central-1_20261208T0905Z_h.json.gz"
    ));
    let run = || {
        watch(
            &f,
            &[
                "--trail-history",
                hist.to_str().unwrap(),
                "--ledger-url",
                "https://watch.ledger.example.invalid:8446",
            ],
        )
    };
    // Replaced: the hash differs.
    std::fs::write(&log, gz(br#"{"Records":[]}"#)).unwrap();
    let (_, lines, _) = run();
    let alarm = |what: &str| {
        lines
            .iter()
            .any(|a| a["id"] == "W-AWS-9" && a["detail"].to_string().contains(what))
    };
    assert!(alarm("SHA-256 differs"), "{lines:?}");
    // 79b3bef4 is live and its evidence is gone: a coverage gap, never a pass (positive
    // case; the run cannot exit 0 or 3).
    assert!(
        lines
            .iter()
            .any(|a| a["id"] == "W-AWS-15-UNCOVERED" && a["subject"].to_string().contains(P79)),
        "{lines:?}"
    );
    assert!(summary(&lines)["not_run"]
        .to_string()
        .contains(&format!("sealing key of {P79} unresolved")));
    // Missing.
    std::fs::remove_file(&log).unwrap();
    let (_, lines, _) = run();
    assert!(
        lines
            .iter()
            .any(|a| a["id"] == "W-AWS-9" && a["detail"].to_string().contains("but missing")),
        "{lines:?}"
    );
    // A future trail start is refused.
    std::fs::write(
        f.dir.join("watch.json"),
        serde_json::to_vec(&json!({"v": 1, "log": "dev", "deployer_arns": [],
            "digest_slack_ms": 900_000, "trail_began_ms": T0 + 100 * H}))
        .unwrap(),
    )
    .unwrap();
    let (code, _, err) = run();
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("trail_began_ms"), "{err}");
    std::fs::remove_dir_all(&f.dir).unwrap();
}

/// A watcher leg that is not configured fails loudly. No
/// --ledger-url and no --no-ledger-leg: exit 2 naming "ledger leg not configured", with the
/// CloudTrail part still judged and printed. With --no-ledger-leg the gap is logged on stderr
/// and in the summary on every run; the flag cannot be combined with --ledger-url.
#[test]
fn an_unconfigured_ledger_leg_fails_loudly_and_disabling_it_is_logged() {
    let f = fixture("noledger", false, false);
    let (code, lines, _) = watch_raw(&f, &[]);
    assert_eq!(code, 2);
    let s = summary(&lines);
    assert!(
        s["not_run"]
            .to_string()
            .contains("ledger leg not configured"),
        "{s}"
    );
    assert_eq!(s["events_judged"], 1);
    let (code, lines, err) = watch_raw(&f, &["--no-ledger-leg"]);
    assert_eq!(code, 3, "{err}");
    assert!(
        err.contains("ledger leg disabled by --no-ledger-leg"),
        "{err}"
    );
    assert!(
        summary(&lines)["not_run"]
            .to_string()
            .contains("coverage gap"),
        "{lines:?}"
    );
    let (code, _, err) = watch_raw(
        &f,
        &[
            "--no-ledger-leg",
            "--ledger-url",
            "https://watch.ledger.example.invalid:8446",
        ],
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("cannot be used with"), "{err}");
    std::fs::remove_dir_all(&f.dir).unwrap();
}

/// watch-config `ledger_began_ms`: accepted in the past (the CloudTrail part runs as before); a
/// future value would exempt every event from matching and is refused (exit 2, naming it).
#[test]
fn a_future_ledger_began_ms_is_refused() {
    let f = fixture("ledgerbegan", false, false);
    let write = |began: i64| {
        std::fs::write(
            f.dir.join("watch.json"),
            serde_json::to_vec(&json!({"v": 1, "log": "dev", "deployer_arns": [],
                "digest_slack_ms": 900_000, "ledger_began_ms": began}))
            .unwrap(),
        )
        .unwrap()
    };
    write(T0);
    let (code, lines, err) = watch(&f, &[]);
    assert_eq!(code, 3, "{err}");
    assert_eq!(summary(&lines)["events_judged"], 1);
    write(T0 + 100 * H);
    let (code, _, err) = watch(&f, &[]);
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("ledger_began_ms must lie between 1970 and now"),
        "{err}"
    );
    std::fs::remove_dir_all(&f.dir).unwrap();
}

/// (B): watch-config sealing_key_pins entries are shape-checked (96-hex pcr0,
/// key id, 64-hex policy_jcs_sha256); a bad entry or an unknown field is refused (exit 2).
#[test]
fn sealing_key_pins_are_shape_checked() {
    let f = fixture("sealpins", false, false);
    let write = |pins: serde_json::Value| {
        std::fs::write(
            f.dir.join("watch.json"),
            serde_json::to_vec(&json!({"v": 1, "log": "dev", "deployer_arns": [],
                "digest_slack_ms": 900_000, "sealing_key_pins": pins}))
            .unwrap(),
        )
        .unwrap()
    };
    let good = json!({"pcr0": "e2".repeat(48), "key_id": "0e4db280-a602-46ef-99fd-6427987b6429",
        "policy_jcs_sha256": "e9".repeat(32)});
    write(json!([good.clone()]));
    let (code, _, err) = watch(&f, &[]);
    assert_eq!(code, 3, "{err}");
    let mut short = good.clone();
    short["pcr0"] = json!("e2".repeat(32));
    let mut arn = good.clone();
    arn["key_id"] = json!("arn:aws:kms:eu-central-1:1:key/x");
    let mut extra = good;
    extra["x"] = json!(1);
    for bad in [short, arn, extra] {
        write(json!([bad]));
        let (code, _, err) = watch(&f, &[]);
        assert_eq!(code, 2, "{bad}: {err}");
    }
    std::fs::remove_dir_all(&f.dir).unwrap();
}

/// Security review: a mis-cased key id or a duplicate pcr0/key_id pin is refused.
#[test]
fn sealing_key_pins_refuse_uppercase_ids_and_duplicates() {
    let f = fixture("sealpins2", false, false);
    let pin = |pcr: &str, key: &str| json!({"pcr0": pcr.repeat(48), "key_id": key, "policy_jcs_sha256": "e9".repeat(32)});
    for pins in [
        json!([pin("e2", "0E4DB280-A602-46EF-99FD-6427987B6429")]),
        json!([pin("e2", "mrk-0000aaaa")]),
        json!([pin("e2", "k-1"), pin("e2", "k-2")]),
        json!([pin("e2", "k-1"), pin("76", "k-1")]),
    ] {
        std::fs::write(
            f.dir.join("watch.json"),
            serde_json::to_vec(&json!({"v": 1, "log": "dev", "deployer_arns": [],
                "digest_slack_ms": 900_000, "sealing_key_pins": pins}))
            .unwrap(),
        )
        .unwrap();
        let (code, _, err) = watch(&f, &[]);
        assert_eq!(code, 2, "{pins}: {err}");
        assert!(err.contains("sealing_key_pins"), "{err}");
    }
    std::fs::remove_dir_all(&f.dir).unwrap();
}

/// approved_event_ids entries are `{event_id, mapping}` objects; a bare string
/// (yesterday's shape), a missing mapping or a malformed id makes the run CouldNotRun (exit 2).
#[test]
fn approved_event_ids_need_an_id_and_a_mapping() {
    let f = fixture("approved", false, false);
    let write = |ids: serde_json::Value| {
        std::fs::write(
            f.dir.join("watch.json"),
            serde_json::to_vec(&json!({"v": 1, "log": "dev", "deployer_arns": [],
                "digest_slack_ms": 900_000, "approved_event_ids": ids}))
            .unwrap(),
        )
        .unwrap()
    };
    let id = "11111111-2222-3333-4444-555555555555";
    write(json!([{"event_id": id, "mapping": "deploy 4ece4eb"}]));
    let (code, out, err) = watch(&f, &[]);
    assert_eq!(code, 3, "{err}");
    let summary = &out.last().unwrap()["summary"];
    assert_eq!(summary["approved_stale"], json!([id]), "{summary}");
    assert_eq!(summary["approved"], json!([]));
    for bad in [
        json!([id]),
        json!([{"event_id": id}]),
        json!([{"event_id": id, "mapping": ""}]),
        json!([{"event_id": "not-an-id", "mapping": "m"}]),
        json!([{"event_id": id, "mapping": "m", "x": 1}]),
    ] {
        write(bad.clone());
        let (code, _, err) = watch(&f, &[]);
        assert_eq!(code, 2, "{bad}: {err}");
    }
    std::fs::remove_dir_all(&f.dir).unwrap();
}

/// `watch once` on the fixture's trail with another release-log mirror and box-config/watch-config
/// for `log` (tests).
fn watch_log(f: &Fixture, mirror: &str, box_config: &str, log: &str) -> (i32, Vec<Value>, String) {
    watch_log_args(f, mirror, box_config, log, &[])
}

fn watch_log_args(
    f: &Fixture,
    mirror: &str,
    box_config: &str,
    log: &str,
    extra: &[&std::ffi::OsStr],
) -> (i32, Vec<Value>, String) {
    let v = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    std::fs::copy(v.join(box_config), f.dir.join("box-config.json")).unwrap();
    std::fs::write(
        f.dir.join("watch.json"),
        serde_json::to_vec(
            &json!({"v": 1, "log": log, "deployer_arns": [], "digest_slack_ms": 900_000}),
        )
        .unwrap(),
    )
    .unwrap();
    // 2026-12-12T09:00:00Z: after the dev-only log's last frozen entry.
    let now = "1797066000000";
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args(["watch", "once", "--log", log, "--mirror"])
        .arg(v.join(mirror))
        .arg("--box-config")
        .arg(f.dir.join("box-config.json"))
        .arg("--watch-config")
        .arg(f.dir.join("watch.json"))
        .arg("--trail")
        .arg(&f.trail)
        .args(["--trail-bucket", BUCKET, "--digest-keys"])
        .arg(f.dir.join("keys.json"))
        .args(["--now-ms", now, "--no-ledger-leg"])
        .args(extra)
        .output()
        .unwrap();
    let lines = String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (
        o.status.code().unwrap(),
        lines,
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// Only the public logs exist: any other log name is refused before anything is read.
#[test]
fn an_unknown_log_name_is_refused() {
    let f = fixture("unknown-log", false, false);
    let (code, lines, err) = watch_log(&f, "dev-releaselog", "box-config.dev.json", "dev-only");
    assert_eq!(code, 2, "{lines:?}\n{err}");
    assert!(lines.is_empty(), "{lines:?}");
    assert!(err.contains("invalid value 'dev-only'"), "{err}");
}

fn pin_file(f: &Fixture, name: &str, body: &[u8]) -> (PathBuf, String) {
    let p = f.dir.join(name);
    std::fs::write(&p, body).unwrap();
    let line = format!(
        "box-config pin: FILE {}, not the built-in pins; box-config provenance UNSIGNED (dev build manifest only)",
        hex::encode(Sha256::digest(body))
    );
    (p, line)
}

fn os(s: &str) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(s)
}

/// Every dev-only flag is refused for the dev log (what
/// staging runs) and the prod log, before anything is read from the network, and prints no banner.
#[test]
fn formats_71_185_dev_flags_are_refused_for_the_dev_and_prod_logs() {
    let f = fixture("dev-flags-refused", false, false);
    let (pins, _) = pin_file(&f, "pins.json", b"{\"v\":1,\"pins\":[]}");
    let ca = f.dir.join("ca.pem");
    std::fs::write(&ca, b"not read").unwrap();
    let flags: Vec<(&str, Vec<&std::ffi::OsStr>)> = vec![
        (
            "--box-config-pin-file",
            vec![os("--box-config-pin-file"), pins.as_os_str()],
        ),
        (
            "--aws-endpoint",
            vec![
                os("--aws-endpoint"),
                os("https://aws:4443"),
                os("--aws-endpoint-ca"),
                ca.as_os_str(),
            ],
        ),
    ];
    // no stand-in code in any build, and the attestation root comes
    // only from the signed box config: neither root option exists, on any log.
    for log in ["dev", "prod"] {
        for flag in ["--standin-root-file", "--attestation-root"] {
            let (code, lines, err) = watch_log_args(
                &f,
                "dev-releaselog",
                "box-config.dev.json",
                log,
                &[os(flag), ca.as_os_str()],
            );
            assert_eq!(code, 2, "{log} {flag}: {err}");
            assert!(lines.is_empty(), "{log} {flag}: {lines:?}");
            assert!(
                err.contains(&format!("unexpected argument '{flag}'")),
                "{log} {flag}: {err}"
            );
        }
    }
    for log in ["dev", "prod"] {
        for (flag, args) in &flags {
            let (code, lines, err) =
                watch_log_args(&f, "dev-releaselog", "box-config.dev.json", log, args);
            assert_eq!(code, 2, "{log} {flag}: {err}");
            assert!(lines.is_empty(), "{log} {flag}: {lines:?}");
            assert!(
                err.contains(&format!(
                    "{flag} is for the dev-only log only (refused for the {log} log)"
                )),
                "{log} {flag}: {err}"
            );
            assert!(!err.contains("FILE"), "{log} {flag}: {err}");
        }
    }
    // --aws-endpoint and its CA come together.
    let (code, _, err) = watch_log_args(
        &f,
        "dev-releaselog",
        "box-config.dev.json",
        "dev",
        &[os("--aws-endpoint"), os("https://aws:4443")],
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--aws-endpoint-ca"), "{err}");
}

/// (one box binary, no stand-in code): a box-config is used only when it is the
/// live release's exact bytes, so an edited one carrying a stand-in block, wherever it sits, is
/// never used, on any log; nothing is judged and no non-AWS root is named.
#[test]
fn formats_71_193_a_box_config_with_a_standin_block_is_never_used() {
    let f = fixture("standin-block", false, false);
    let v = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    for (log, mirror, file) in [
        ("dev", "dev-releaselog", "box-config.dev.json"),
        ("prod", "dev-releaselog", "box-config.dev.json"),
    ] {
        let base: Value = serde_json::from_slice(&std::fs::read(v.join(file)).unwrap()).unwrap();
        let mut top = base.clone();
        top["standin"] = json!({"root_pem": "x", "trust_root_sha256": "37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4"});
        let mut nested = base.clone();
        nested["aws"]["StandIn_Root_Pem"] = json!("x");
        for (name, bc) in [("top", &top), ("nested", &nested)] {
            let p = f.dir.join(format!("bc-{log}-{name}.json"));
            std::fs::write(&p, serde_json::to_vec(bc).unwrap()).unwrap();
            let (code, lines, err) = watch_log_args(&f, mirror, p.to_str().unwrap(), log, &[]);
            assert_eq!(code, 2, "{name} {log}: {err}");
            assert!(lines.is_empty(), "{name} {log}: {lines:?}");
            assert!(!err.contains("NOT AWS"), "{name} {log}: {err}");
            if log != "prod" {
                // prod: the dev mirror does not verify under prod's root, refused even earlier.
                assert!(
                    err.contains("is not the live release's"),
                    "{name} {log}: {err}"
                );
            }
        }
    }
}

/// A canonical ledger root-key pin with one (throwaway, random) ML-DSA-65-sized public key.
fn ledger_pin_bytes() -> Vec<u8> {
    let mut pk = vec![0u8; 1952];
    aws_lc_rs::rand::SecureRandom::fill(&SystemRandom::new(), &mut pk).unwrap();
    let pin = pb_formats::ledger::LedgerRootKeyPin {
        v: 1,
        log_id: "pb-ledger-dev-2".into(),
        keys: vec![pb_formats::ledger::LedgerRootKey {
            from_epoch: 1,
            root_key_id: pb_formats::common::Hash32::of(&pk),
            public_key: pb_formats::common::B64u::encode(&pk),
            kms_key_arn: "arn:aws:kms:eu-central-1:0:key/x".into(),
        }],
    };
    // l.538: canonical LedgerRootKeyPin bytes plus exactly one "\n".
    let mut b = pb_formats::canonical::canonical_bytes(&pin).unwrap();
    b.push(b'\n');
    b
}

#[test]
fn formats_71_31_public_store_and_ledger_pin_are_named_and_need_each_other() {
    let f = fixture("public-store", false, false);
    let store = f.dir.join("store");
    std::fs::create_dir_all(&store).unwrap();
    let pin_bytes = ledger_pin_bytes();
    let pin = f.dir.join("ledger-root-key.json");
    std::fs::write(&pin, &pin_bytes).unwrap();
    let pin_line = format!(
        "pin: FILE {}, not the built-in pin",
        hex::encode(Sha256::digest(&pin_bytes))
    );
    let store_line = format!("public store: {} (directory)", store.display());
    // Staging's log too: the root check is not a dev-only override (no pin is built in yet).
    let (code, lines, err) = watch_log_args(
        &f,
        "dev-releaselog",
        "box-config.dev.json",
        "dev",
        &[
            os("--public-store"),
            store.as_os_str(),
            os("--ledger-root-pin-file"),
            pin.as_os_str(),
        ],
    );
    assert!(code == 0 || code == 3, "{code}\n{lines:?}\n{err}");
    let e: Vec<&str> = err.lines().collect();
    assert_eq!(&e[..2], &[pin_line.as_str(), store_line.as_str()], "{err}");
    assert_eq!(
        &e[e.len() - 2..],
        &[pin_line.as_str(), store_line.as_str()],
        "{err}"
    );
    let s = summary(&lines);
    assert_eq!(s["dev_config"], json!([pin_line, store_line]), "{s}");

    // Each needs the other; bad inputs are refused before anything runs.
    let junk = f.dir.join("junk.json");
    std::fs::write(&junk, b"{\"v\":1}").unwrap();
    // l.538 negatives (the file above, exact, is the anchor): no newline, two, CRLF, a
    // space. Each exit 2, naming what was checked.
    let body = &pin_bytes[..pin_bytes.len() - 1];
    let spaced = String::from_utf8(body.to_vec())
        .unwrap()
        .replacen(':', ": ", 1);
    for (i, (why, bytes)) in [
        ("no trailing newline", body.to_vec()),
        ("more than one trailing newline", [body, b"\n\n"].concat()),
        ("CRLF", [body, b"\r\n"].concat()),
        (
            "not the canonical bytes",
            [spaced.as_bytes(), b"\n"].concat(),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let bad = f.dir.join(format!("bad-pin-{i}.json"));
        std::fs::write(&bad, &bytes).unwrap();
        let args = [
            os("--public-store"),
            store.as_os_str(),
            os("--ledger-root-pin-file"),
            bad.as_os_str(),
        ];
        let (code, lines, err) =
            watch_log_args(&f, "dev-releaselog", "box-config.dev.json", "dev", &args);
        assert_eq!(code, 2, "{why}: {err}");
        assert!(
            err.contains(why) && lines.is_empty(),
            "{why}: {err} {lines:?}"
        );
    }
    let mut noncanon = pin_bytes.clone();
    noncanon.push(b'\n');
    let nc = f.dir.join("noncanon.json");
    std::fs::write(&nc, &noncanon).unwrap();
    let nodir = f.dir.join("no-such-store");
    for args in [
        vec![os("--public-store"), store.as_os_str()],
        vec![os("--ledger-root-pin-file"), pin.as_os_str()],
        vec![
            os("--public-store"),
            store.as_os_str(),
            os("--ledger-root-pin-file"),
            junk.as_os_str(),
        ],
        vec![
            os("--public-store"),
            store.as_os_str(),
            os("--ledger-root-pin-file"),
            nc.as_os_str(),
        ],
        vec![
            os("--public-store"),
            nodir.as_os_str(),
            os("--ledger-root-pin-file"),
            pin.as_os_str(),
        ],
        vec![
            os("--public-store"),
            os("http://ledger/x"),
            os("--ledger-root-pin-file"),
            pin.as_os_str(),
        ],
    ] {
        let (code, lines, err) =
            watch_log_args(&f, "dev-releaselog", "box-config.dev.json", "dev", &args);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(lines.is_empty(), "{args:?}: {lines:?}");
    }
}
