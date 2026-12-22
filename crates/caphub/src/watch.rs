//! `caphub watch once`: one pass of the PB watcher over its inputs. The checks are the
//! `caphub-watch` library (ALARMS.md); this module only reads
//! inputs and prints results:
//!
//! - the release log (built-in, fetched anonymously, or a mirror), verified as `caphub verify`
//!   does: W-REL;
//! - a directory mirroring the CloudTrail bucket (`AWSLogs/.../CloudTrail/...` log files and
//!   `.../CloudTrail-Digest/...` digests, `.json` or `.json.gz`; each digest's S3 metadata in a
//!   sidecar `<file>.meta.json` {"signature", "signature-algorithm"}): W-AWS-9 first, then W-AWS-1..5
//!   and W-AWS-13 ONLY from log files a verified digest lists with a matching hash (ALARMS.md
//!   "Reader requirement");
//! - `release/box-config.<log>.json` and a reviewed `watch.<log>.json` (deployers, slack, when
//!   the trail began);
//! - with the KMS part (--ledger-url): each activated version's sealing key, resolved from the
//!   historic trail days around its activation (S3, or a `--trail-history` directory), whose
//!   digests are checked by signature only (never fed into the freshness or coverage clocks);
//!   then W-AWS-15 on the window.
//!
//! Output: one JSON object per alarm on stdout, then one summary object naming what did not run
//! or ran only in part. Exit: 0 no alarm, 3 alarms, 1 a HALT (an alarm whose action is HALT or
//! that carries a halt scope), 2 could not run, 6 this watcher is too old to read the release log.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use base64::Engine;
use caphub_verify::cli::EXIT_READER_TOO_OLD;
use caphub_verify::publog;
use caphub_watch::alarm::{Action, Alarm, AlarmId, HaltScope};
use caphub_watch::digest::{DigestFile, DigestKey, LogFile};
use caphub_watch::sealing::SealingConfig;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const EXIT_HALT: u8 = 1;
const EXIT_ERROR: u8 = 2;
const EXIT_ALARMS: u8 = 3;
/// Largest CloudTrail file read, compressed or not (AWS delivers far smaller ones).
const MAX_FILE: u64 = 64 << 20;
/// Largest decompressed CloudTrail file.
const MAX_INFLATED: u64 = 256 << 20;
/// Largest total of inflated CloudTrail files held in one pass.
const MAX_TOTAL: u64 = 4 << 30;
/// Largest delivery slack watch-config may set (2 h).
const MAX_DIGEST_SLACK_MS: i64 = 2 * 3_600_000;

#[derive(Debug, clap::Subcommand)]
pub enum WatchCmd {
    /// One pass over the inputs: alarms as JSON lines, then a summary; exit 0/3/1(HALT)/2.
    Once(OnceArgs),
}

#[derive(Debug, clap::Args)]
pub struct OnceArgs {
    /// Which release log (built-in trust root and bucket).
    #[arg(long, value_enum, default_value = "dev")]
    log: publog::Log,
    /// Use this release-log mirror instead of fetching the log.
    #[arg(long)]
    mirror: Option<PathBuf>,
    /// Where a fetched log is kept (default ~/.cache/caphub/releaselog-<log>).
    #[arg(long)]
    cache_dir: Option<PathBuf>,
    /// release/box-config.<log>.json (accounts, roles, signing bucket).
    #[arg(long)]
    box_config: PathBuf,
    /// DEV-ONLY LOG ONLY (refused for every log of this build): the PCR0 → box-config sha256 pins,
    /// read from this file INSTEAD of the ones built into this release. For a dev box whose
    /// PCR0 does not measure its config, bound only by an unsigned dev build manifest. Every run
    /// names the file's sha256 and "box-config provenance UNSIGNED (dev build manifest only)"
    /// first and last, in the summary, and as a not_run gap. Refused for the dev and prod logs.
    /// JSON: {"pins":[{"box_config_sha256":"<64 hex>","pcr0":"<96 hex>"}],"v":1}.
    #[arg(long)]
    box_config_pin_file: Option<PathBuf>,
    /// The reviewed watch.<log>.json (deployers, slack).
    #[arg(long)]
    watch_config: PathBuf,
    /// CloudTrail: `s3://<bucket>/AWSLogs/<account>/CloudTrail/<region>/` (read with the standard
    /// AWS credentials; the digests from the matching CloudTrail-Digest prefix), or a directory
    /// mirroring the bucket (object keys as relative paths; tests and replays).
    #[arg(long)]
    trail: String,
    /// The CloudTrail bucket's name, for a directory --trail (digests sign `bucket/object`).
    #[arg(long)]
    trail_bucket: Option<String>,
    /// With a directory --trail: a second directory mirroring the bucket for the HISTORIC days
    /// around each activation (sealing-key resolution; tests and replays). With
    /// S3 those days are read from the bucket.
    #[arg(long)]
    trail_history: Option<PathBuf>,
    /// Digest public keys: JSON {fingerprint: {"alg": "SHA256withRSA" | "Ed25519", "key_b64": …}}.
    /// Required with a directory --trail; with S3 they come from CloudTrail ListPublicKeys.
    #[arg(long)]
    digest_keys: Option<PathBuf>,
    /// With S3: how far back to read CloudTrail (whole UTC days covering it).
    #[arg(long, default_value_t = 3)]
    lookback_hours: i64,
    /// The watcher's clock, Unix ms (default: now). Debug builds only (replays and tests): a
    /// production watcher never takes its clock from a flag.
    #[cfg_attr(debug_assertions, arg(long))]
    #[cfg_attr(not(debug_assertions), arg(skip))]
    now_ms: Option<i64>,
    #[arg(long, default_value_t = 30)]
    timeout_secs: u64,
    /// Ledger access for W-KMS-1..6.
    #[command(flatten)]
    kms: crate::watch_kms::KmsArgs,
}

/// `watch.<log>.json`: what box-config does not say. Reviewed like the release files.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchConfig {
    v: u16,
    log: String,
    /// The named deployer principals (W-AWS-13 exemptions).
    deployer_arns: Vec<String>,
    /// CloudTrail delivery slack for the digest freshness and coverage checks.
    digest_slack_ms: i64,
    /// reviewed, append-only `{event_id, mapping}` entries; see `apply_approvals`.
    #[serde(default)]
    approved_event_ids: Vec<ApprovedEvent>,
    /// When this account's trail began (Unix ms): versions activated earlier cannot have their
    /// sealing key resolved from CloudTrail and are listed "unresolvable (pre-trail)".
    #[serde(default)]
    trail_began_ms: Option<i64>,
    /// When the ledger the box writes its records to began (Unix ms), e.g. the switch to the
    /// staging ledger. Box and door KMS events before it are not matched (their records are in an
    /// earlier ledger) and are named in not_run as a coverage gap, never passed.
    #[serde(default)]
    ledger_began_ms: Option<i64>,
    /// (B), staging only: sealing keys made outside key-admin, pinned by key id
    /// and the JCS SHA-256 of their policy. Refused on the prod log (key-admin per spec there).
    #[serde(default)]
    sealing_key_pins: Vec<caphub_watch::sealing::SealingPin>,
    /// Record keys of earlier boots as the ledger keeps them (`RecordSigner`), so
    /// records of switched-off box versions still in the window verify; each is re-verified
    /// against the Nitro root every run (`watch_kms::historic_pins`).
    #[serde(default)]
    record_signers: Vec<pb_formats::api::RecordSigner>,
}

pub fn run(c: WatchCmd) -> ExitCode {
    match c {
        WatchCmd::Once(mut a) => {
            let err = |e: String| {
                eprintln!("caphub watch: {}", caphub_verify::cli::clean(e));
                ExitCode::from(EXIT_ERROR)
            };
            // Dev configuration (dev-only log only) is checked and read ONCE, before any network
            // call: the bytes named are the bytes used.
            let (file_pins, banners) = match dev_config(&mut a) {
                Ok(d) => d,
                Err(e) => return err(e),
            };
            for b in &banners {
                eprintln!("{b}");
            }
            let code = match once(&a, file_pins.as_ref(), &banners) {
                Ok(code) => ExitCode::from(code),
                Err(e) => err(e),
            };
            for b in &banners {
                eprintln!("{b}");
            }
            code
        }
    }
}

/// The dev-only flags, refused for every log this build knows: the box-config
/// pin file, the AWS endpoint and its CA (dev-only log only), the ledger pin and public store. Returns the box-config
/// pins and one banner line per flag in use; the parsed endpoint and root go into `a.kms`.
fn dev_config(a: &mut OnceArgs) -> Result<(Option<FilePins>, Vec<String>), String> {
    let mut banners = Vec::new();
    let file_pins = match &a.box_config_pin_file {
        None => None,
        Some(p) => Some(read_box_config_pin_file(a.log, p)?),
    };
    if let Some(fp) = &file_pins {
        banners.push(fp.line.clone());
    }
    if let Some(url) = a.kms.aws_endpoint.clone() {
        devonly_only(a.log, "--aws-endpoint")?;
        let ca_path = a
            .kms
            .aws_endpoint_ca
            .clone()
            .ok_or("--aws-endpoint needs --aws-endpoint-ca")?;
        let ca = read_capped(&ca_path, 64 << 10)?;
        let ep = caphub_s3::aws_json::Endpoint::new(&url, &ca)?;
        banners.push(format!(
            "aws endpoint: {} (dev-only log only), NOT AWS; TLS trusts only CA FILE {}",
            ep.base,
            hex::encode(Sha256::digest(&ca))
        ));
        a.kms.endpoint = Some(ep);
    }
    // root check: any log (no pin is built in yet), always named.
    if let Some(p) = a.kms.ledger_root_pin_file.clone() {
        let bytes = read_capped(&p, 64 << 10)?;
        // l.538: canonical LedgerRootKeyPin bytes plus exactly one "\n", checked byte-exact.
        let pin = caphub_verify::ledger::pins::parse_pin_file(&bytes)
            .map_err(|e| format!("{}: ledger root key pin file refused: {e}", p.display()))?;
        caphub_verify::ledger::epoch::check_pin(&pin)
            .map_err(|e| format!("{}: ledger root key pin: {e}", p.display()))?;
        banners.push(caphub_verify::cli::pin_file_line(&bytes));
        a.kms.ledger_pin = Some(pin);
    }
    if let Some(s) = &a.kms.public_store {
        let st = caphub_verify::ledger::public::Store::open(s, std::time::Duration::from_secs(30))?;
        banners.push(format!(
            "public store: {} ({})",
            s.chars().take(200).collect::<String>(),
            if st.is_https() { "https" } else { "directory" }
        ));
    }
    Ok((file_pins, banners))
}

/// The exact provenance words every run with a box-config pin file prints.
pub(crate) const BOX_CONFIG_UNSIGNED: &str =
    "box-config provenance UNSIGNED (dev build manifest only)";

/// Box-config pins read from `--box-config-pin-file` (dev logs only), with the line naming them.
#[derive(Debug)]
pub(crate) struct FilePins {
    pub(crate) pins: Vec<(String, String)>,
    pub(crate) line: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinFile {
    v: u32,
    pins: Vec<PinFileEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinFileEntry {
    pcr0: String,
    box_config_sha256: String,
}

/// Dev-only configuration is keyed on the log's TRUST ROOT
/// being the dev-only root, never on the log name ("dev" is staging's log). pb-releaselog
/// decides, and only a dev-log build has a dev-only root at all.
pub(crate) fn is_devonly_root(log: publog::Log) -> bool {
    log.trust_root()
        .is_some_and(|r| pb_releaselog::is_dev_log(&pb_formats::common::Hash32(r.to_string())))
}

/// Dev-only configuration is accepted for the dev-only log ONLY:
/// never for the dev log (what staging runs) or prod.
pub(crate) fn devonly_only(log: publog::Log, flag: &str) -> Result<(), String> {
    if is_devonly_root(log) {
        Ok(())
    } else {
        Err(format!(
            "{flag} is for the dev-only log only (refused for the {} log)",
            log.name()
        ))
    }
}

/// Reads and strictly checks a box-config pin file: dev-only log only, v 1, at
/// least one pin, lowercase-hex PCR0 (96) and sha256 (64), no PCR0 twice. Fails closed.
pub(crate) fn read_box_config_pin_file(log: publog::Log, p: &Path) -> Result<FilePins, String> {
    devonly_only(log, "--box-config-pin-file")?;
    let raw = read_capped(p, 64 << 10)?;
    let f: PinFile = serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", p.display()))?;
    if f.v != 1 {
        return Err(format!("{}: unknown version {}", p.display(), f.v));
    }
    if f.pins.is_empty() {
        return Err(format!("{}: no pins", p.display()));
    }
    let lower_hex = |s: &str, n: usize| {
        s.len() == n
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut pins = Vec::new();
    for e in f.pins {
        if !lower_hex(&e.pcr0, 96) || !lower_hex(&e.box_config_sha256, 64) {
            return Err(format!(
                "{}: a pin needs a 96-hex pcr0 and a 64-hex box_config_sha256 (lowercase)",
                p.display()
            ));
        }
        if !seen.insert(e.pcr0.clone()) {
            return Err(format!("{}: pcr0 {} pinned twice", p.display(), e.pcr0));
        }
        pins.push((e.pcr0, e.box_config_sha256));
    }
    Ok(FilePins {
        pins,
        line: format!(
            "box-config pin: FILE {}, not the built-in pins; {BOX_CONFIG_UNSIGNED}",
            hex::encode(Sha256::digest(&raw))
        ),
    })
}

fn read_json<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T, String> {
    let b = read_capped(p, 4 << 20)?;
    serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))
}

/// Reads a regular file (never through a symlink) of at most `max` bytes.
/// Reads a regular file (never through a symlink) of at most `max` bytes. Opened once: the open
/// handle must be the very file `lstat` checked (same device and inode), and the read is capped,
/// so swapping in a symlink or a bigger file between the check and the read gains nothing.
fn read_capped(p: &Path, max: u64) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::MetadataExt;
    let bad = || format!("{}: not a regular file of at most {max} bytes", p.display());
    let m = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if !m.file_type().is_file() || m.len() > max {
        return Err(bad());
    }
    let f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let h = f.metadata().map_err(|e| format!("{}: {e}", p.display()))?;
    if !h.file_type().is_file() || h.dev() != m.dev() || h.ino() != m.ino() {
        return Err(format!("{}: changed while being read", p.display()));
    }
    let mut out = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if out.len() as u64 > max {
        return Err(bad());
    }
    Ok(out)
}

fn inflate(name: &str, raw: Vec<u8>) -> Result<Vec<u8>, String> {
    if !name.ends_with(".gz") {
        return Ok(raw);
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(raw.as_slice())
        .take(MAX_INFLATED + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{name}: not gzip: {e}"))?;
    if out.len() as u64 > MAX_INFLATED {
        return Err(format!("{name}: larger than {MAX_INFLATED} bytes inflated"));
    }
    Ok(out)
}

/// Every file under `dir` as (relative key with '/', path). Symlinks are an error, never followed.
fn walk(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let e = e.map_err(|e| e.to_string())?;
            let t = e.file_type().map_err(|e| e.to_string())?;
            let p = e.path();
            if t.is_symlink() {
                return Err(format!("{}: a symlink in the trail directory", p.display()));
            } else if t.is_dir() {
                todo.push(p);
            } else if t.is_file() {
                let rel = p
                    .strip_prefix(dir)
                    .map_err(|e| e.to_string())?
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((rel, p));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn digest_keys(p: &Path) -> Result<BTreeMap<String, DigestKey>, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct K {
        alg: String,
        key_b64: String,
    }
    let m: BTreeMap<String, K> = read_json(p)?;
    m.into_iter()
        .map(|(fp, k)| {
            let b = base64::engine::general_purpose::STANDARD
                .decode(&k.key_b64)
                .map_err(|_| format!("digest key {fp}: key_b64 is not base64"))?;
            let key = match k.alg.as_str() {
                "SHA256withRSA" => DigestKey::RsaPkcs1Sha256(b),
                "Ed25519" => DigestKey::Ed25519(b),
                a => return Err(format!("digest key {fp}: unknown alg {a}")),
            };
            Ok((fp, key))
        })
        .collect()
}

fn box_config_str(v: &serde_json::Value, path: &[&str]) -> Result<String, String> {
    path.iter()
        .try_fold(v, |v, k| v.get(*k))
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .ok_or_else(|| format!("box-config: missing {}", path.join(".")))
}

/// box-config interim pins, keyed by the activated box version's PCR0:
/// (PCR0, SHA-256 of the exact `release/box-config.<log>.json` baked into that image). The signed
/// Release entry carries no box-config hash (it is only in the unsigned build manifest), so the
/// watcher pins it here. Keyed by PCR0, not release seq: the PCR0 measures the image the
/// box-config is baked into, and a new release's PCR0 is known from its build before it is
/// logged, so its pin can ship before the switch. Provenance (signed log entry → commit →
/// `git show <commit>:release/box-config.dev.json | sha256sum`, checked 2026-12-10):
/// - release 13 (0.1.0-dev.4), commit 8bf0ca87 → 2fc17989…
/// - release 17 (0.1.0-dev.5), commit c436538 → 907d0cd1…
/// - release 21 (0.1.0-dev.6), commit b7906a56 → 8ad48d00… (live since activation 23)
/// - 0.1.0-dev.7, commit 2bd43269 → 8ad48d00…; its PCR0 from the build manifest
///   build-dev.json of signing-box CI run 48536008149 (images, head 2bd43269; manifest sha256
///   5627820c…, downloaded from GitHub and matching the local copy).
/// - 0.1.0-dev.8, commit 7144b9ab → 8ad48d00… (git show, checked 2026-12-10);
///   its PCR0 from build-dev.json of signing-box images run 48596703065 (head 7144b9ab;
///   manifest sha256 3ab4cd2f…, aws-door's record copy; measurements-dev.json agrees).
/// - 0.1.0-dev.9, commit d5c1acc1 → 90b77ce1… (box-config changed in bec5574:
///   it adds ledger.log_id "pb-ledger-staging"; git show, checked
///   2026-12-11); its PCR0
///   from build-dev.json of signing-box images run 48700100715 (head d5c1acc1; manifest sha256
///   42a8245b…, matching the run's checksums.txt; measurements-dev.json agrees).
/// - 0.1.0-dev.10, commit d7bff30d → 90b77ce1… (unchanged since bec5574; git show,
///   checked 2026-12-11); its PCR0 from build-dev.json of signing-box images run 48707689097
///   (head d7bff30d; manifest sha256 0aead1d2…, matching the run's checksums.txt;
///   measurements-dev.json agrees).
/// - 0.1.0-dev.11, commit 7f3ba9ba → 00a8ec61… (box-config changed in ca98610:
///   it adds ledger.root_key_pin, anchor_tx_base, explorer_base; git show, checked
///   2026-12-11); its
///   PCR0 from build-dev.json of signing-box images run 48714023436 (head 7f3ba9ba; manifest sha256
///   0ddbe573…, matching the run's checksums.txt, and its box_config_sha256 agrees;
///   measurements-dev.json agrees).
/// - 0.1.0-dev.12, commit 984c44b8 → 88c685c2… (git show, checked 2026-12-11);
///   its PCR0 from measurements-dev.json of signing-box images run 48718324643 (head 984c44b8;
///   968b900d…; build-dev.json 58127df4… names the commit and box_config_sha256 88c685c2; both
///   match the run's checksums.txt).
const DEV_BOX_CONFIG_PINS: &[(&str, &str)] = &[
    (
        "79b3bef4a175ad31fd3f2a0611f438f68dd57cdf1b4780d485eee95132eeca50296a6bdf7cf797607e20b792bbda7b90",
        "2fc179890e2edc8951cebf80d062df522768dce8d3aad4f39b9b9b2cc8848f85",
    ),
    (
        "760107d5685aa75af7bd69692e6d972f55b77580fafb9c08bca310c2dc9329fa4ee6bc26fc239da13d8f53d2e85ad3ca",
        "907d0cd1ee1b4ba9dccaece976f6e409ea2a552760cd65b68b10f40c60d2af58",
    ),
    (
        "e26574a3ac915286507d2646fe4a31e63c7d78e89a2e7ead0ecdabc75864270121b5716406b1c9f659986e5dced0e898",
        "8ad48d0059c8561bf72648f51d1eda336985f2bcf3ab8fd6b99702613346a276",
    ),
    (
        "f761cde4a3a81839b64c91d18774f4d63427798212c878ae5c889a615c3e4f65eb70f458191cec454454089997bc9260",
        "8ad48d0059c8561bf72648f51d1eda336985f2bcf3ab8fd6b99702613346a276",
    ),
    (
        "140db43a670095bd9237568e96adac37cc535dd4031c3b0abd7369b9122d87424b8722c8d82e474be6995a6adfc9a0c5",
        "8ad48d0059c8561bf72648f51d1eda336985f2bcf3ab8fd6b99702613346a276",
    ),
    (
        "b946d24c7213e2b3df5d9abe5f6d4841ef99ba8fa89d4db805b5fedf21340f0dea60540089ecbdb0ebd125b2a8cd527f",
        "90b77ce1268597ed73434e55a4df64d774daf24873f6badd68f76a138dff45dd",
    ),
    (
        "f72b28b7180a2a2b3680e6790d1625232c74a99972e1f70d034a00bf31407adcbbac29cb726c78caec981a4b03bb914a",
        "90b77ce1268597ed73434e55a4df64d774daf24873f6badd68f76a138dff45dd",
    ),
    (
        "eb1e6ecb742aae81d347f1a6b8d192f45ebc1a1d54b75f01620715bd33e862a310913dbe6f0d5a61aaf25ebed8adc110",
        "00a8ec61912f0a1107362ddb8124ad3a40497eb60c514b2cef491e1fce3e7975",
    ),
    (
        "8dcd5bccbca6c680b73aff2a99cb4980863c995362c28614a3644caf9d7fd0de0a73ec076508a97fc9859ce1fe97748a",
        "88c685c28e77d9ad3fcdee8b123224623cde7e0d813abb055431a43de31dcd8f",
    ),
];

pub(crate) fn box_config_pins(log: publog::Log) -> &'static [(&'static str, &'static str)] {
    match log {
        publog::Log::Dev => DEV_BOX_CONFIG_PINS,
        publog::Log::Prod => &[],
    }
}

/// the attestation root of a run from its (already release-bound)
/// box config under the log's trust root `tr`. A release-named config (`dev13`: named by its release's
/// signed box_config_sha256) that fails pb-releaselog's shared rule or our compiled Amazon Root
/// CA 1-4 pin is signed and live: W-REL-8, and the root is then judged by the root rule alone (a
/// non-AWS root off the dev-only log is still refused outright). The trust root is always the
/// log's own (built in, never a flag); tests pass throwaway roots here.
pub(crate) fn judge_box_config(
    tr: &pb_formats::common::Hash32,
    bc_raw: &[u8],
    bc_sha256: &str,
    dev13: bool,
) -> Result<(caphub_verify::attroot::AttestationRoot, Option<Alarm>), String> {
    match caphub_verify::attroot::root_from_config(bc_raw, tr, dev13) {
        Ok(r) => Ok((r, None)),
        Err(e) if dev13 => {
            let alarm = Alarm {
                id: AlarmId::Rel8,
                subject: format!("box config {bc_sha256}"),
                detail: e,
                halt: None,
            };
            Ok((
                caphub_verify::attroot::root_from_config(bc_raw, tr, false)?,
                Some(alarm),
            ))
        }
        Err(e) => Err(e),
    }
}

/// The box-config of the live box version: the newest activation whose version the log still
/// allows; its release's signed box_config_sha256 (`true`) or, for an earlier release without it, its pin
/// (`false`). No live activation, or an earlier release's live PCR0 without a pin, refuses.
pub(crate) fn box_config_for_live<P: AsRef<str>, H: AsRef<str>>(
    rep: &pb_releaselog::LogReport,
    pins: &[(P, H)],
) -> Result<(String, bool), String> {
    let live = live_versions(rep);
    let act = rep
        .activations
        .iter()
        .filter(|a| live.contains(&a.pcr0))
        .max_by_key(|a| a.seq)
        .ok_or("the release log has no live activation: no box-config to judge with")?;
    // a box release that signs box_config_sha256 names its config's sha256 in the signed log
    // itself; that binding wins over any pin table.
    if let Some(h) = rep
        .releases
        .get(&act.release_seq)
        .and_then(|r| r.box_config_sha256.as_ref())
    {
        return Ok((h.0.clone(), true));
    }
    pins.iter()
        .find(|(p, _)| p.as_ref() == act.pcr0)
        .map(|(_, h)| (h.as_ref().to_string(), false))
        .ok_or_else(|| {
            format!(
                "no box-config pin for the live box version {} (release {}): refusing to judge",
                act.pcr0, act.release_seq
            )
        })
}

/// A CloudTrail digest's S3 user metadata `signature` and `signature-algorithm`, as response
/// headers (lower-cased by the client). AWS CloudTrail User Guide, "CloudTrail digest file
/// structure": the digest file's signature and its algorithm are in the object's metadata.
const META_SIGNATURE: &str = "x-amz-meta-signature";
const META_SIGNATURE_ALGORITHM: &str = "x-amz-meta-signature-algorithm";

/// One CloudTrail object: its key, inflated body and (digests) its S3 signature metadata.
struct TrailFile {
    key: String,
    body: Vec<u8>,
    meta: Option<(String, String)>,
}

struct Trail {
    bucket: String,
    files: Vec<TrailFile>,
    /// Set when read from S3 (later reads of historic days, ListPublicKeys).
    s3: Option<S3Trail>,
}

/// The S3 trail: the watched account's CloudTrail prefix and its digest prefix.
struct S3Trail {
    client: caphub_s3::client::S3Client,
    prefix: String,
    digest_prefix: String,
    creds: caphub_s3::client::Creds,
    region: String,
}

type Day = (i64, u32, u32);

/// The UTC days covering `from_ms..=to_ms`.
fn days_between(from_ms: i64, to_ms: i64) -> BTreeSet<Day> {
    let mut days = BTreeSet::new();
    let mut t = from_ms;
    while t <= to_ms {
        days.insert(ymd(t));
        t += 86_400_000;
    }
    days.insert(ymd(to_ms));
    days
}

/// Most log files fetched by key because a digest lists them outside the folders read.
const MAX_LISTED_EXTRA: usize = 2_000;

/// Log files that a digest in `b` lists but the day folders read did not hold. A digest just
/// after 00:00Z lists files in the previous day's folder; without them W-AWS-9 would call them
/// missing (live false alarm, 2026-12-10). Each is fetched by key, only under the watched trail
/// prefix, and then judged like any other file (hash against the verified digest). A 404 stays
/// missing, so W-AWS-9 still reports a deleted file; any other error fails the run.
fn s3_fetch_listed(s: &S3Trail, bucket: &str, b: &mut Budget) -> Result<(), String> {
    for key in listed_outside(&b.files, bucket, &s.prefix)? {
        match s.client.get_object(&key, MAX_FILE) {
            Ok((raw, _)) => b.add(key, raw, None)?,
            Err(caphub_s3::client::S3Error::Fatal(m)) if m.starts_with("HTTP 404") => {}
            Err(e) => return Err(format!("{key}: {e}")),
        }
    }
    Ok(())
}

/// The log keys that the digests among `files` list, under `prefix`, and that `files` lacks.
fn listed_outside(files: &[TrailFile], bucket: &str, prefix: &str) -> Result<Vec<String>, String> {
    let have: BTreeSet<&str> = files.iter().map(|f| f.key.as_str()).collect();
    let digests: Vec<DigestFile> = files
        .iter()
        .filter(|f| f.key.contains("/CloudTrail-Digest/"))
        .map(|f| DigestFile {
            bucket: bucket.to_string(),
            key: f.key.clone(),
            uncompressed: f.body.clone(),
            signature_hex: String::new(),
            signing_algorithm: String::new(),
        })
        .collect();
    let want: Vec<String> = caphub_watch::digest::listed_log_keys(&digests)
        .into_iter()
        .filter(|k| k.starts_with(prefix) && is_data(k) && !have.contains(k.as_str()))
        .collect();
    if want.len() > MAX_LISTED_EXTRA {
        return Err(format!(
            "digests list {} log files outside the folders read (more than {MAX_LISTED_EXTRA})",
            want.len()
        ));
    }
    Ok(want)
}

/// The data and digest objects of `days`, added to `b` (digests with their S3 signature metadata).
fn s3_fetch_days(s: &S3Trail, days: &BTreeSet<Day>, b: &mut Budget) -> Result<(), String> {
    for (y, m, d) in days {
        for p in [s.prefix.as_str(), s.digest_prefix.as_str()] {
            let day = format!("{p}{y:04}/{m:02}/{d:02}/");
            for key in s
                .client
                .list_keys(&day, 20_000)
                .map_err(|e| format!("{day}: {e}"))?
            {
                if !is_data(&key) {
                    continue;
                }
                let (raw, headers) = s
                    .client
                    .get_object(&key, MAX_FILE)
                    .map_err(|e| format!("{key}: {e}"))?;
                let meta = (p != s.prefix).then(|| {
                    let h = |n: &str| headers.get(n).cloned().unwrap_or_default();
                    let m = (h(META_SIGNATURE), h(META_SIGNATURE_ALGORITHM));
                    if m.0.is_empty() || m.1.is_empty() {
                        // Diagnosis only (stderr, never the alarm stream): which header NAMES
                        // the GET returned. Values are never printed.
                        eprintln!(
                            "caphub watch: digest {key}: GET returned no {META_SIGNATURE} or {META_SIGNATURE_ALGORITHM}; response header names: {:?}",
                            headers.keys().collect::<Vec<_>>()
                        );
                    }
                    m
                });
                b.add(key, raw, meta)?;
            }
        }
    }
    Ok(())
}

fn is_data(k: &str) -> bool {
    (k.ends_with(".json") || k.ends_with(".json.gz")) && !k.ends_with(".meta.json")
}

/// Inflates each file and keeps a running total under MAX_TOTAL.
struct Budget {
    total: u64,
    files: Vec<TrailFile>,
}

impl Budget {
    fn new() -> Self {
        Budget {
            total: 0,
            files: Vec::new(),
        }
    }
    fn add(
        &mut self,
        key: String,
        raw: Vec<u8>,
        meta: Option<(String, String)>,
    ) -> Result<(), String> {
        let body = inflate(&key, raw)?;
        self.total += body.len() as u64;
        if self.total > MAX_TOTAL {
            return Err(format!(
                "CloudTrail holds more than {MAX_TOTAL} bytes inflated"
            ));
        }
        self.files.push(TrailFile { key, body, meta });
        Ok(())
    }
}

/// Every data file under a directory mirroring the bucket, digests with their sidecar metadata.
fn dir_files(dir: &Path, b: &mut Budget) -> Result<(), String> {
    for (key, path) in walk(dir)? {
        if !is_data(&key) {
            continue;
        }
        let meta = if key.contains("/CloudTrail-Digest/") {
            #[derive(Deserialize)]
            struct Meta {
                signature: String,
                #[serde(rename = "signature-algorithm")]
                signing_algorithm: String,
            }
            match read_json::<Meta>(&PathBuf::from(format!("{}.meta.json", path.display()))) {
                Ok(m) => Some((m.signature, m.signing_algorithm)),
                Err(e) => {
                    // Reported; the digest then fails to verify (W-AWS-9), never passes.
                    eprintln!("digest metadata: {}", caphub_verify::cli::clean(e));
                    None
                }
            }
        } else {
            None
        };
        b.add(key, read_capped(&path, MAX_FILE)?, meta)?;
    }
    Ok(())
}

/// UTC (year, month, day) of Unix ms (Howard Hinnant's civil_from_days).
fn ymd(ms: i64) -> (i64, u32, u32) {
    let z = ms.div_euclid(86_400_000) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// The run's window: the UTC days covering the lookback.
fn window_days(a: &OnceArgs, now_ms: i64) -> BTreeSet<Day> {
    days_between(now_ms - a.lookback_hours * 3_600_000, now_ms)
}

fn load_trail(a: &OnceArgs, bc: &serde_json::Value, now_ms: i64) -> Result<Trail, String> {
    let mut b = Budget::new();
    if let Some(rest) = a.trail.strip_prefix("s3://") {
        let (bucket, prefix) = rest
            .split_once('/')
            .ok_or("--trail s3://<bucket>/<prefix>/")?;
        // Exactly the watched (signing) account's trail in the pinned region: never another
        // account's folder in a shared trail bucket.
        let want = format!(
            "AWSLogs/{}/CloudTrail/{}/",
            box_config_str(bc, &["aws", "account_id"])?,
            box_config_str(bc, &["aws", "region"])?
        );
        if bucket.is_empty() || prefix != want {
            return Err(format!(
                "--trail must be s3://<bucket>/{want} (the box-config's account and region)"
            ));
        }
        if !(1..=48).contains(&a.lookback_hours) {
            return Err("--lookback-hours must be 1..=48".into());
        }
        if a.trail_history.is_some() {
            return Err(
                "--trail-history is for a directory --trail (S3 reads history itself)".into(),
            );
        }
        let region = box_config_str(bc, &["aws", "region"])?;
        let creds = caphub_s3::client::Creds::from_env()
            .ok_or("no AWS credentials in the environment (the Lambda role provides them)")?;
        let mut cfg = caphub_s3::client::S3Config::new(
            &format!("https://s3.{region}.amazonaws.com"),
            &region,
            bucket,
        );
        cfg.creds = Some(creds.clone());
        cfg.timeout = Duration::from_secs(a.timeout_secs);
        let s3 = S3Trail {
            client: caphub_s3::client::S3Client::new(cfg).map_err(|e| e.to_string())?,
            prefix: prefix.to_string(),
            digest_prefix: prefix.replacen("/CloudTrail/", "/CloudTrail-Digest/", 1),
            creds,
            region,
        };
        s3_fetch_days(&s3, &window_days(a, now_ms), &mut b)?;
        s3_fetch_listed(&s3, bucket, &mut b)?;
        return Ok(Trail {
            bucket: bucket.to_string(),
            files: b.files,
            s3: Some(s3),
        });
    }
    let bucket = a
        .trail_bucket
        .clone()
        .ok_or("a directory --trail needs --trail-bucket")?;
    dir_files(Path::new(&a.trail), &mut b)?;
    Ok(Trail {
        bucket,
        files: b.files,
        s3: None,
    })
}

/// CloudTrail's digest public keys valid from `start_ms` to now (`ListPublicKeys`, every page), by
/// fingerprint. `start_ms` reaches back to the oldest historic day read, not only the window.
fn cloudtrail_public_keys(
    s3: &S3Trail,
    start_ms: i64,
    now_ms: i64,
    timeout: Duration,
) -> Result<BTreeMap<String, DigestKey>, String> {
    let mut keys = BTreeMap::new();
    let mut token: Option<String> = None;
    for _ in 0..100 {
        let mut req = serde_json::json!({"StartTime": start_ms / 1000, "EndTime": now_ms / 1000});
        if let Some(t) = &token {
            req["NextToken"] = serde_json::Value::String(t.clone());
        }
        let v = caphub_s3::aws_json::call(
            &s3.creds,
            &s3.region,
            "cloudtrail",
            "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.ListPublicKeys",
            &req,
            timeout,
        )?;
        let list = v
            .get("PublicKeyList")
            .and_then(|l| l.as_array())
            .ok_or("ListPublicKeys: no PublicKeyList")?;
        for k in list {
            let fp = k.get("Fingerprint").and_then(|x| x.as_str());
            let val = k.get("Value").and_then(|x| x.as_str());
            let (Some(fp), Some(val)) = (fp, val) else {
                return Err("ListPublicKeys: an entry without Fingerprint or Value".into());
            };
            let der = base64::engine::general_purpose::STANDARD
                .decode(val)
                .map_err(|_| "ListPublicKeys: Value is not base64".to_string())?;
            keys.insert(fp.to_ascii_lowercase(), DigestKey::RsaPkcs1Sha256(der));
        }
        match v.get("NextToken").and_then(|t| t.as_str()) {
            Some(t) if !t.is_empty() && token.as_deref() != Some(t) => token = Some(t.to_string()),
            _ => return Ok(keys),
        }
    }
    Err("ListPublicKeys: more than 100 pages".into())
}

/// Largest alarm field printed (bytes). CloudWatch Logs truncates an event over 256 KB, which would
/// break the JSON line the alarm metric filter matches; subject and detail can carry CloudTrail
/// text an attacker chooses, so every alarm line stays short and whole.
const MAX_FIELD: usize = 2048;

/// `s` cut to at most MAX_FIELD bytes on a character boundary, marked when cut.
fn cap_field(s: &str) -> String {
    if s.len() <= MAX_FIELD {
        return s.to_string();
    }
    let mut end = MAX_FIELD;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…[truncated {} bytes]", &s[..end], s.len() - end)
}

/// Trail files split into digests, log files (key and SHA-256) and the log bodies by key.
fn split_files(
    files: Vec<TrailFile>,
    bucket: &str,
) -> (Vec<DigestFile>, Vec<LogFile>, BTreeMap<String, Vec<u8>>) {
    let mut digests = Vec::new();
    let mut logs = Vec::new();
    let mut bodies = BTreeMap::new();
    for f in files {
        if f.key.contains("/CloudTrail-Digest/") {
            // A digest without its metadata cannot verify: an empty signature fails (W-AWS-9).
            let (signature_hex, signing_algorithm) = f.meta.unwrap_or_default();
            digests.push(DigestFile {
                bucket: bucket.to_string(),
                key: f.key,
                uncompressed: f.body,
                signature_hex,
                signing_algorithm,
            });
        } else if f.key.contains("/CloudTrail/") {
            logs.push(LogFile {
                key: f.key.clone(),
                sha256_hex: hex::encode(Sha256::digest(&f.body)),
            });
            bodies.insert(f.key, f.body);
        }
    }
    (digests, logs, bodies)
}

/// The events and the raw `Records[]` entries of the log files in `verified` only; anything
/// unreadable in a verified file is W-AWS-9.
fn parse_verified(
    bodies: &BTreeMap<String, Vec<u8>>,
    verified: &BTreeSet<String>,
    alarms: &mut Vec<Alarm>,
) -> (Vec<caphub_watch::trail::TrailEvent>, Vec<serde_json::Value>) {
    let aws9 = |subject: String, detail: String| Alarm {
        id: AlarmId::Aws9,
        subject,
        detail,
        halt: None,
    };
    let mut events = Vec::new();
    let mut raw = Vec::new();
    for (key, body) in bodies {
        if !verified.contains(key) {
            continue;
        }
        let doc: serde_json::Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                alarms.push(aws9(
                    format!("log {key}"),
                    format!("verified log file is not JSON: {e}"),
                ));
                continue;
            }
        };
        match caphub_watch::trail::parse_records(&doc) {
            Ok((evs, errs)) => {
                events.extend(evs);
                for e in errs {
                    alarms.push(aws9(
                        format!("log {key} record {}", e.index),
                        format!("unreadable record: {}", e.what),
                    ));
                }
                if let Some(recs) = doc.get("Records").and_then(|r| r.as_array()) {
                    raw.extend(recs.iter().cloned());
                }
            }
            Err(e) => alarms.push(aws9(format!("log {key}"), e)),
        }
    }
    (events, raw)
}

/// Raw records with one copy per eventID (CloudTrail can deliver a record twice, and the window
/// and the historic days may overlap): a duplicate must never count as a second CreateAlias.
fn dedupe_raw(raw: Vec<serde_json::Value>) -> Vec<serde_json::Value> {
    let mut seen = BTreeSet::new();
    raw.into_iter()
        .filter(|r| match r.get("eventID").and_then(|i| i.as_str()) {
            Some(id) => seen.insert(id.to_string()),
            None => true,
        })
        .collect()
}

/// Unix ms at 00:00 UTC of a civil day (Howard Hinnant's days_from_civil).
fn day_start_ms((y, m, d): Day) -> i64 {
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400_000
}

/// Which sealing keys to resolve, and from which historic days.
struct SealingPlan {
    /// Every PCR0 ever activated since the trail began (switched-off ones included).
    wanted: BTreeSet<String>,
    /// PCR0s activated before the trail began: unresolvable from CloudTrail.
    pre_trail: BTreeSet<String>,
    /// Days to read besides the window: activation −7 days … +2 days, not before the trail
    /// began, not after today.
    days: BTreeSet<Day>,
}

/// Window of trail searched around an activation (the runbook creates the alias before it).
const SEAL_BEFORE_MS: i64 = 7 * 86_400_000;
const SEAL_AFTER_MS: i64 = 2 * 86_400_000;
/// Most historic days read in one run.
const MAX_HISTORIC_DAYS: usize = 400;

fn sealing_plan(
    rep: &pb_releaselog::LogReport,
    trail_began_ms: Option<i64>,
    window: &BTreeSet<Day>,
    now_ms: i64,
) -> SealingPlan {
    let mut plan = SealingPlan {
        wanted: BTreeSet::new(),
        pre_trail: BTreeSet::new(),
        days: BTreeSet::new(),
    };
    for act in &rep.activations {
        if trail_began_ms.is_some_and(|t| act.stored_at < t) {
            plan.pre_trail.insert(act.pcr0.clone());
            continue;
        }
        plan.wanted.insert(act.pcr0.clone());
        let from = (act.stored_at - SEAL_BEFORE_MS).max(trail_began_ms.unwrap_or(i64::MIN));
        let to = (act.stored_at + SEAL_AFTER_MS).min(now_ms);
        if from <= to {
            plan.days.extend(days_between(from, to));
        }
    }
    // A version activated twice (once before the trail) still resolves from the later one.
    plan.pre_trail.retain(|p| !plan.wanted.contains(p));
    plan.days.retain(|d| !window.contains(d));
    // Bounded: the most recent days first (the newest versions matter most).
    while plan.days.len() > MAX_HISTORIC_DAYS {
        plan.days.pop_first();
    }
    plan
}

/// PCR0s the release log still allows: an activation period with no end.
fn live_versions(rep: &pb_releaselog::LogReport) -> BTreeSet<String> {
    rep.box_version_periods
        .iter()
        .filter(|(_, periods)| periods.iter().any(|(_, to)| to.is_none()))
        .map(|(p, _)| p.clone())
        .collect()
}

fn once(a: &OnceArgs, file_pins: Option<&FilePins>, banners: &[String]) -> Result<u8, String> {
    let now_ms = a.now_ms.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    });
    // Configuration.
    let wc: WatchConfig = read_json(&a.watch_config)?;
    let bc_raw = read_capped(&a.box_config, 4 << 20)?;
    let bc: serde_json::Value =
        serde_json::from_slice(&bc_raw).map_err(|e| format!("{}: {e}", a.box_config.display()))?;
    // The deployed box-config must be the one baked into the activated release: a locally edited
    // copy could blind the account checks. Fails closed.
    // It is bound (below, before anything else is read with it) to exactly the live release's
    // signed box_config_sha256 or, for an earlier release without it, its pin (box_config_for_live).
    let pins: Vec<(String, String)> = match file_pins {
        Some(fp) => fp.pins.clone(),
        None => box_config_pins(a.log)
            .iter()
            .map(|(p, h)| (p.to_string(), h.to_string()))
            .collect(),
    };
    // a box release that signs box_config_sha256 names its config's sha256 in the signed log,
    // so the pin table is only for earlier releases without it; `box_config_for_live` requires exactly the
    // live release's binding (or pin), fail closed.
    let bc_sha256 = hex::encode(Sha256::digest(&bc_raw));
    // the release log is read and the box config bound to the live release BEFORE the
    // config steers anything else (which accounts, buckets or roles are read): an unsigned
    // config never chooses what the watcher reads.
    // Release log: W-REL.
    let trust_root = a
        .log
        .trust_root()
        .ok_or_else(|| format!("no {} release log is built into this caphub", a.log.name()))?;
    let mirror = match &a.mirror {
        Some(m) => m.clone(),
        None => {
            let dir = a
                .cache_dir
                .clone()
                .or_else(|| publog::default_cache_dir(a.log))
                .ok_or("no cache directory: give --cache-dir or --mirror")?;
            let url = a
                .log
                .bucket_url()
                .ok_or("this release log has no public bucket")?;
            publog::sync(url, &dir, Duration::from_secs(a.timeout_secs))
                .map_err(|e| format!("release log: {e}"))?;
            dir
        }
    };
    let (rep, stored) = match read_log(&mirror, trust_root)? {
        Ok(read) => read,
        Err(code) => return Ok(code),
    };
    let integrations = integration_status(&rep, &stored, trust_root)?;
    drop(stored);
    let (want, dev13) = box_config_for_live(&rep, &pins)?;
    if bc_sha256 != want {
        return Err(format!(
            "box-config sha256 {bc_sha256} is not the live release's {want}: refusing to judge with it"
        ));
    }
    // the attestation root comes ONLY from this (now release-bound) box config;
    // a non-AWS root is refused unless the log's trust root is the dev-only root. A release-named
    // config that fails the shared box-config rule or our own Amazon Root CA 1-4 pin is signed and
    // live, so it is an ALARM (W-REL-8), not only a refusal; the root is then judged by the root rule
    // alone so the rest of the run still happens.
    let tr = pb_formats::common::Hash32(trust_root.to_string());
    let (att_root, cfg_alarm) = judge_box_config(&tr, &bc_raw, &bc_sha256, dev13)?;
    let att_banner = att_root.banner();
    if let Some(b) = &att_banner {
        eprintln!("{b}");
    }
    if wc.v != 1 {
        return Err(format!("watch-config: unknown version {}", wc.v));
    }
    // A huge slack would silently switch off the freshness and coverage alarms: fail closed.
    if !(0..=MAX_DIGEST_SLACK_MS).contains(&wc.digest_slack_ms) {
        return Err(format!(
            "watch-config: digest_slack_ms must be 0..={MAX_DIGEST_SLACK_MS}"
        ));
    }
    // A trail start in the future would make every version "pre-trail" and switch off sealing
    // resolution and W-AWS-15: fail closed.
    if wc.trail_began_ms.is_some_and(|t| t > now_ms || t < 0) {
        return Err("watch-config: trail_began_ms must lie between 1970 and now".into());
    }
    // A future ledger start would exempt every event from matching: fail closed.
    if wc.ledger_began_ms.is_some_and(|t| t > now_ms || t < 0) {
        return Err("watch-config: ledger_began_ms must lie between 1970 and now".into());
    }
    check_approvals(&wc.approved_event_ids)?;
    // (B): sealing_key_pins only for the `dev` log; prod sealing keys come from key-admin.
    if !wc.sealing_key_pins.is_empty() && a.log != publog::Log::Dev {
        return Err("watch-config: sealing_key_pins are accepted only with --log dev".into());
    }
    let (mut pin_pcrs, mut pin_keys) = (BTreeSet::new(), BTreeSet::new());
    for p in &wc.sealing_key_pins {
        p.check().map_err(|e| format!("watch-config: {e}"))?;
        // One key per version and one version per key: a duplicate would make the pick ambiguous.
        if !pin_pcrs.insert(&p.pcr0) || !pin_keys.insert(&p.key_id) {
            return Err(format!(
                "watch-config: sealing_key_pins: duplicate pcr0 or key_id ({} / {})",
                p.pcr0, p.key_id
            ));
        }
    }
    let bc_log = box_config_str(&bc, &["log"])?;
    if wc.log != a.log.name() || bc_log != a.log.box_config_name() {
        return Err(format!(
            "--log {} but watch-config is for {} and box-config for {}",
            a.log.name(),
            wc.log,
            bc_log
        ));
    }
    let aws_cfg = caphub_watch::aws_events::AwsConfig {
        accounts: vec![
            box_config_str(&bc, &["aws", "account_id"])?,
            box_config_str(&bc, &["aws", "operations_account_id"])?,
        ],
        key_admin_role_arns: vec![box_config_str(&bc, &["aws", "key_admin_role_arn"])?],
        door_role_arns: vec![box_config_str(&bc, &["aws", "door_role_arn"])?],
        signing_bucket: box_config_str(&bc, &["aws", "signing_bucket"])?,
        deployer_arns: wc.deployer_arns.clone(),
    };

    let trail = load_trail(a, &bc, now_ms)?;
    let seal_cfg = SealingConfig {
        account: box_config_str(&bc, &["aws", "account_id"])?,
        region: box_config_str(&bc, &["aws", "region"])?,
        key_admin_role_arn: box_config_str(&bc, &["aws", "key_admin_role_arn"])?,
        pins: wc.sealing_key_pins.clone(),
    };
    // Sealing-key resolution reads historic trail days: only when the KMS part runs.
    let resolve_sealing = a.kms.enabled();

    let mut alarms: Vec<Alarm> = Vec::new();
    let mut ran: Vec<&str> = Vec::new();

    alarms.extend(caphub_watch::rel_checks::from_report(&rep));
    alarms.extend(cfg_alarm);
    ran.push("W-REL");

    // Historic trail days around each activation (sealing keys), read once the
    // release log says which versions there are.
    let window = window_days(a, now_ms);
    let plan = sealing_plan(&rep, wc.trail_began_ms, &window, now_ms);
    let mut history = Budget::new();
    if resolve_sealing {
        match (trail.s3.as_ref(), &a.trail_history) {
            (Some(s3), _) => s3_fetch_days(s3, &plan.days, &mut history)?,
            (None, Some(dir)) => dir_files(dir, &mut history)?,
            (None, None) => {}
        }
    }
    let keys = match (&a.digest_keys, trail.s3.as_ref()) {
        (Some(p), _) => digest_keys(p)?,
        (None, Some(s3)) => {
            let window_start = now_ms - (a.lookback_hours + 2) * 3_600_000;
            let start = plan.days.first().map_or(window_start, |&d| {
                window_start.min(day_start_ms(d) - 86_400_000)
            });
            cloudtrail_public_keys(s3, start, now_ms, Duration::from_secs(a.timeout_secs))?
        }
        (None, None) => return Err("a directory --trail needs --digest-keys".into()),
    };

    // CloudTrail: digests first; events only from log files a verified digest vouches for.
    let (digests, logs, bodies) = split_files(trail.files, &trail.bucket);
    let (digest_alarms, verified) =
        caphub_watch::digest::check_verified(&digests, &logs, &keys, now_ms, wc.digest_slack_ms);
    alarms.extend(digest_alarms);
    ran.push("W-AWS-9");
    let (events, window_raw) = parse_verified(&bodies, &verified, &mut alarms);
    let (events, conflicting) = caphub_watch::trail::dedupe(events);
    alarms.extend(caphub_watch::trail::conflict_alarms(&conflicting));
    alarms.extend(caphub_watch::aws_events::check(&aws_cfg, &events));
    ran.extend(["W-AWS-1..5", "W-AWS-13"]);

    // Sealing keys: resolved from the activation-era trail, the historic days
    // checked by digest signature only (never fed into the freshness or coverage clocks), plus
    // the window. Then W-AWS-15 on the window's records.
    let mut not_run: Vec<String> = Vec::new();
    // A box-config pin file is a named gap, never a silent pass.
    not_run.extend(banners.iter().cloned());
    not_run.extend(att_banner.iter().cloned());
    let mut sealing: BTreeMap<String, String> = BTreeMap::new();
    let mut uncovered = false;
    if resolve_sealing {
        let (h_digests, h_logs, h_bodies) = split_files(history.files, &trail.bucket);
        // The log-day folders read: a listed file missing from one of them is an alarm.
        let folder = |k: &str| {
            k.rsplit_once('/')
                .map(|(d, _)| d.replacen("/CloudTrail-Digest/", "/CloudTrail/", 1))
        };
        let read: BTreeSet<String> = h_digests
            .iter()
            .map(|d| d.key.as_str())
            .chain(h_logs.iter().map(|l| l.key.as_str()))
            .filter_map(folder)
            .collect();
        let in_scope = |k: &str| folder(k).is_some_and(|f| read.contains(&f));
        let (h_verified, h_alarms) =
            caphub_watch::digest::verified_by_signature(&h_digests, &h_logs, &keys, &in_scope);
        alarms.extend(h_alarms);
        let (_, mut raw) = parse_verified(&h_bodies, &h_verified, &mut alarms);
        raw.extend(window_raw.iter().cloned());
        let raw = dedupe_raw(raw);
        let resolved = caphub_watch::sealing::resolve(&raw, &plan.wanted, &seal_cfg);
        alarms.extend(resolved.alarms);
        let live = live_versions(&rep);
        alarms.extend(caphub_watch::sealing::control_changes(
            &window_raw,
            &resolved.keys,
            &live,
            &seal_cfg,
        ));
        ran.push("W-AWS-15");
        // amendment: a LIVE version without a resolved sealing key is a coverage gap,
        // never a pass (exit 2); switched-off ones stay "partial".
        for p in live
            .iter()
            .filter(|p| plan.pre_trail.contains(*p) || resolved.unresolved.contains_key(*p))
        {
            uncovered = true;
            alarms.push(Alarm {
                id: AlarmId::Aws15Uncovered,
                subject: format!("box version {p}"),
                detail: "live, but its sealing key could not be resolved from the verified trail: W-AWS-15 cannot cover it".into(),
                halt: None,
            });
        }
        for p in &plan.pre_trail {
            not_run.push(format!(
                "sealing key of {p}: unresolvable (pre-trail); its KMS checks are partial"
            ));
        }
        for (p, why) in &resolved.unresolved {
            not_run.push(cap_field(&format!(
                "sealing key of {p} unresolved ({why}); its KMS checks are partial"
            )));
        }
        sealing = resolved.keys;
    } else {
        not_run.push("W-AWS-15 and sealing-key resolution (need --ledger-url; not configured or disabled by --no-ledger-leg)".into());
    }

    // W-KMS-1..6 from the ledger. CloudTrail is complete up to the newest log a verified digest
    // vouches for, less the delivery slack.
    let trail_complete_until_ms = verified
        .iter()
        .filter_map(|k| caphub_watch::digest::log_key_time_ms(k))
        .max()
        .map_or(0, |t| t - wc.digest_slack_ms);
    let str_of = |p: &[&str]| box_config_str(&bc, p);

    let kms = crate::watch_kms::run(
        &a.kms,
        &bc,
        &rep,
        &events,
        trail_complete_until_ms,
        now_ms,
        Duration::from_secs(a.timeout_secs),
        &str_of,
        &sealing,
        wc.ledger_began_ms,
        &wc.sealing_key_pins,
        &wc.record_signers,
        &att_root,
    );
    // A KMS failure never hides what was already found (its own alarms included): they are
    // printed, a HALT still exits 1; otherwise the run could not complete (exit 2).
    let kms_failed = kms.failed;
    alarms.extend(kms.alarms);
    ran.extend(kms_ran(&kms.status));
    // approved events: switched-off box versions from the verified release log.
    let off: BTreeSet<&str> = rep
        .switched_off
        .iter()
        .filter_map(|s| match s {
            pb_formats::releaselog::SwitchScope::BoxVersion { pcr0 } => Some(pcr0.as_str()),
            _ => None,
        })
        .collect();
    let seen: BTreeSet<&str> = events.iter().map(|e| e.event_id.as_str()).collect();
    let (alarms, approvals) = apply_approvals(alarms, &wc.approved_event_ids, &seen, &off);

    // Output: one JSON object per alarm, then the summary.
    let mut halt = false;
    for al in &alarms {
        halt |= is_halt(al);
        let v = serde_json::json!({
            "id": al.id.code(),
            "action": format!("{:?}", al.id.action()),
            "subject": cap_field(&al.subject),
            "detail": cap_field(&al.detail),
            "halt": al.halt.as_ref().map(|h| cap_field(&format!("{h:?}"))),
        });
        println!("{v}");
    }
    // KMS checks that did not run, or ran only in part, are named here, not only in "kms".
    for s in kms.status.iter().filter(|s| *s != "ran") {
        not_run.push(cap_field(s));
    }
    println!(
        "{}",
        serde_json::json!({"summary": {
            "log": a.log.name(),
            "box_config_pin": file_pins.map(|fp| fp.line.as_str()),
            "dev_config": banners,
            "attestation_root": {"kind": crate::watch_kms::attestation_root_kind(&att_root), "sha256": att_root.sha256.0},
            "integrations": integrations,
            "alarms": alarms.len(),
            "approved": approvals.approved,
            "approval_refused": approvals.refused,
            "approved_stale": approvals.stale,
            "halt": halt,
            "events_judged": events.len(),
            "log_files": logs.len(),
            "log_files_verified": verified.len(),
            "digests": digests.len(),
            "ran": ran,
            "not_run": not_run,
            "kms": {"status": kms.status, "records": kms.records, "pending": kms.pending, "matched": kms.matched},
        }})
    );
    // An uncovered live version, like a failed KMS part, can never exit 0 or 3.
    Ok(exit_code(&alarms, kms_failed || uncovered))
}

/// The checks the KMS part ran, for the summary's `ran`: when the ledger leg ran, W-KMS-1..6 and
/// the W-LED checks read_ledger itself runs (W-LED-1 seq gap or repeat within a boot, W-LED-9 box
/// version), named so a reader of the summary sees them (ci-repro). Nothing when it did not run.
fn kms_ran(status: &[String]) -> Vec<&'static str> {
    if !status.iter().any(|s| s == "ran") {
        return vec![];
    }
    let mut v = vec!["W-KMS-1..6"];
    v.extend(crate::watch_kms::LEDGER_LEG_LED_CHECKS);
    // only when the public-store inclusion check ran (else its NOT CHECKED line).
    if status
        .iter()
        .any(|s| s.starts_with("W-LED-12 inclusion: ") && s.contains("proven against"))
    {
        v.push("W-LED-12 (inclusion vs signed epoch roots)");
    }
    v
}

/// One watch-config `approved_event_ids` entry: the exact CloudTrail eventID
/// and its triage mapping (deploy, ticket or decision). A bare string, an unknown field, a
/// malformed id or an empty mapping makes the run CouldNotRun (exit 2), never ignored.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovedEvent {
    event_id: String,
    mapping: String,
}

/// CloudTrail eventIDs are lowercase UUIDs (8-4-4-4-12 hex).
fn is_event_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn check_approvals(list: &[ApprovedEvent]) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for e in list {
        if !is_event_uuid(&e.event_id) {
            return Err(format!(
                "watch-config: approved_event_ids: {} is not a CloudTrail eventID (lowercase UUID)",
                cap_field(&e.event_id)
            ));
        }
        if e.mapping.trim().is_empty() || e.mapping.len() > 1024 {
            return Err(format!(
                "watch-config: approved_event_ids: {} has no mapping (or one over 1024 bytes)",
                e.event_id
            ));
        }
        if !seen.insert(e.event_id.as_str()) {
            return Err(format!(
                "watch-config: approved_event_ids: {} is listed twice",
                e.event_id
            ));
        }
    }
    Ok(())
}

/// What `apply_approvals` decided, for the summary.
#[derive(Debug, Default)]
struct Approvals {
    /// Approved alarms: neither alarmed nor HALTed.
    approved: Vec<serde_json::Value>,
    /// HALT-class alarms whose approval does not count (not a switched-off box version): kept.
    refused: Vec<serde_json::Value>,
    /// Approved ids not seen in the window (no event, no alarm).
    stale: Vec<String>,
}

/// approved events. A W-AWS alarm about one CloudTrail event (subject exactly
/// `event <eventID>`) whose eventID is in `approved_event_ids` is approved when it is ALARM-class;
/// when it is HALT-class only if its halt scope is a box version the verified release log has
/// switched off (`off`), else it still HALTs. Never by principal, ARN pattern or time window; no
/// other alarm family (W-KMS, W-LED, W-REL, …) can be approved. An approved id neither among the
/// window's events (`seen`) nor named by an alarm is stale: reported, not an error.
/// An id CloudTrail delivered in differing copies (a W-AWS-9 names it) is never approved.
fn apply_approvals(
    alarms: Vec<Alarm>,
    list: &[ApprovedEvent],
    seen: &BTreeSet<&str>,
    off: &BTreeSet<&str>,
) -> (Vec<Alarm>, Approvals) {
    let by_id: BTreeMap<&str, &ApprovedEvent> =
        list.iter().map(|e| (e.event_id.as_str(), e)).collect();
    let conflicted: BTreeSet<String> = alarms
        .iter()
        .filter(|a| a.id == AlarmId::Aws9)
        .filter_map(|a| a.subject.strip_prefix("event ").map(String::from))
        .collect();
    let mut named: BTreeSet<&str> = BTreeSet::new();
    let (mut kept, mut out) = (Vec::new(), Approvals::default());
    for al in alarms {
        let hit = if al.id.code().starts_with("W-AWS-") {
            al.subject
                .strip_prefix("event ")
                .and_then(|e| by_id.get_key_value(e))
        } else {
            None
        };
        let Some((&id, ap)) = hit else {
            kept.push(al);
            continue;
        };
        named.insert(id);
        // An event CloudTrail delivered in differing copies (W-AWS-9) is not the event that was
        // reviewed: nothing about it is approved, the W-AWS-9 itself included.
        if conflicted.contains(id) {
            out.refused
                .push(serde_json::json!({"id": al.id.code(), "event": id,
                "mapping": cap_field(&ap.mapping), "halt": is_halt(&al), "why": "W-AWS-9"}));
            kept.push(al);
            continue;
        }
        let halt = is_halt(&al);
        let off_version = match &al.halt {
            Some(HaltScope::BoxVersion(p)) => off.contains(p.as_str()),
            _ => false,
        };
        let v = serde_json::json!({"id": al.id.code(), "event": id,
            "mapping": cap_field(&ap.mapping), "halt": halt});
        if !halt || off_version {
            out.approved.push(v);
        } else {
            out.refused.push(v);
            kept.push(al);
        }
    }
    out.stale = list
        .iter()
        .map(|e| e.event_id.as_str())
        .filter(|i| !named.contains(i) && !seen.contains(i))
        .map(String::from)
        .collect();
    (kept, out)
}

/// A HALT: the alarm's own action, or any alarm carrying a halt scope (W-AWS-3 and W-AWS-15 halt
/// a box version while their id's action is ALARM).
pub(crate) fn is_halt(a: &Alarm) -> bool {
    a.id.action() == Action::Halt || a.halt.is_some()
}

/// `YYYY-MM-DD hh:mm UTC` of Unix ms.
fn utc_minute(ms: i64) -> String {
    let (y, m, d) = ymd(ms);
    let min = ms.rem_euclid(86_400_000) / 60_000;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", min / 60, min % 60)
}

/// The summary's lines on integrations: each one in force, then each published one not activated yet.
fn integration_status(
    rep: &pb_releaselog::LogReport,
    stored: &[pb_releaselog::StoredEntry],
    trust_root: &str,
) -> Result<Vec<String>, String> {
    use caphub_verify::cli::exchange_name;
    let hosts = |i: &pb_formats::integration::Integration| {
        let names: Vec<&str> = i.hosts.iter().map(|h| h.api.as_str()).collect();
        names.join(", ")
    };
    let mut out: Vec<String> = rep
        .integrations
        .iter()
        .flat_map(|(exchange, all)| all.iter().map(move |i| (exchange, i)))
        .map(|(exchange, i)| {
            cap_field(&format!(
                "{}: entry {} in force since {} (activated at seq {}{}), hosts {}",
                exchange_name(*exchange),
                i.integration_seq,
                utc_minute(i.stored_at),
                i.seq,
                if i.fast_lane { ", fast lane" } else { "" },
                hosts(&i.integration)
            ))
        })
        .collect();
    let root = pb_formats::common::Hash32(trust_root.trim().to_ascii_lowercase());
    let waiting = caphub_watch::rel_checks::waiting_integrations(stored, &root)
        .map_err(|e| format!("release log: {e}"))?;
    for w in waiting {
        out.push(cap_field(&format!(
            "{}: entry {} published {}, NOT ACTIVATED, without the fast lane not before {}, staging {}, hosts {}",
            exchange_name(w.integration.exchange),
            w.seq,
            utc_minute(w.visible_at),
            utc_minute(w.visible_at.saturating_add(pb_releaselog::FOURTEEN_DAYS_MS)),
            if w.staging_passed { "passed" } else { "not passed" },
            hosts(&w.integration)
        )));
    }
    Ok(out)
}

/// A release-log report and the stored entries it was made from.
type ReadLog = (pb_releaselog::LogReport, Vec<pb_releaselog::StoredEntry>);

/// The verified release log, or the exit code to end with: a log that goes on but not for this build has
/// its own (nothing after that entry is known, so nothing can be judged).
fn read_log(mirror: &std::path::Path, trust_root: &str) -> Result<Result<ReadLog, u8>, String> {
    match caphub_verify::cli::load_log_entries(mirror, trust_root) {
        Ok(read) => Ok(Ok(read)),
        Err(c) if c == ExitCode::from(EXIT_READER_TOO_OLD) => Ok(Err(EXIT_READER_TOO_OLD)),
        Err(_) => Err("the release log does not verify (see above)".to_string()),
    }
}

/// The exit code: any HALT alarm 1 (it wins over everything), else a failed or unverified KMS
/// part 2, else any alarm 3, else 0. Never 0 while an alarm stands or the KMS part failed.
fn exit_code(alarms: &[Alarm], kms_failed: bool) -> u8 {
    if alarms.iter().any(is_halt) {
        EXIT_HALT
    } else if kms_failed {
        EXIT_ERROR
    } else if alarms.is_empty() {
        0
    } else {
        EXIT_ALARMS
    }
}

#[cfg(test)]
mod tests {
    /// Live false W-AWS-9 (2026-12-10): the 00:41Z digest lists a 2026/12/09 log file, but the run
    /// read only the 2026/12/10 folders. Those files are fetched by key: only listed ones, only
    /// under the watched prefix, never one already read.
    #[test]
    fn digests_listing_files_outside_the_folders_read_are_fetched_by_key() {
        const P: &str = "AWSLogs/0096/CloudTrail/eu-central-1/";
        let dkey =
            "AWSLogs/0096/CloudTrail-Digest/eu-central-1/2026/12/10/d_20261210T004149Z.json.gz";
        let prev_day =
            format!("{P}2026/12/09/0096_CloudTrail_eu-central-1_20261209T2350Z_a.json.gz");
        let read = format!("{P}2026/12/10/0096_CloudTrail_eu-central-1_20261210T0005Z_b.json.gz");
        let digest = serde_json::json!({
            "digestStartTime": "2026-12-09T23:41:49Z", "digestEndTime": "2026-12-10T00:41:49Z",
            "digestS3Bucket": "trail", "digestS3Object": dkey, "digestPublicKeyFingerprint": "fp",
            "logFiles": [
                {"s3Object": prev_day, "hashValue": "aa"},
                {"s3Object": read, "hashValue": "bb"},
                {"s3Object": "AWSLogs/OTHER/CloudTrail/eu-central-1/2026/12/09/x.json.gz", "hashValue": "cc"},
            ],
        });
        let files = vec![
            super::TrailFile {
                key: dkey.into(),
                body: digest.to_string().into_bytes(),
                meta: None,
            },
            super::TrailFile {
                key: read.clone(),
                body: b"{}".to_vec(),
                meta: None,
            },
        ];
        assert_eq!(
            super::listed_outside(&files, "trail", P).unwrap(),
            vec![prev_day]
        );
        // A digest naming another bucket lists nothing (it fails to parse here and in W-AWS-9).
        assert!(super::listed_outside(&files, "other-bucket", P)
            .unwrap()
            .is_empty());
    }

    /// A watcher that read `x-amz-meta-signing-algorithm` (wrong) judged every real
    /// digest unverifiable. CloudTrail writes user metadata `signature` and
    /// `signature-algorithm`.
    #[test]
    fn digest_metadata_header_names_are_cloudtrails() {
        assert_eq!(super::META_SIGNATURE, "x-amz-meta-signature");
        assert_eq!(
            super::META_SIGNATURE_ALGORITHM,
            "x-amz-meta-signature-algorithm"
        );
    }

    #[test]
    fn utc_days() {
        assert_eq!(super::ymd(0), (1970, 1, 1));
        assert_eq!(super::ymd(1_796_810_400_000), (2026, 12, 9));
        assert_eq!(super::ymd(1_709_251_199_000), (2024, 2, 29));
        assert_eq!(super::ymd(1_709_251_200_000), (2024, 3, 1));
        assert_eq!(super::ymd(1_798_761_599_000), (2026, 12, 31));
        assert_eq!(super::ymd(1_798_761_600_000), (2027, 1, 1));
    }
}

#[cfg(test)]
mod cap_tests {
    use super::{cap_field, MAX_FIELD};

    #[test]
    fn alarm_fields_are_capped_on_a_char_boundary_and_marked() {
        assert_eq!(cap_field("short"), "short");
        let long = "é".repeat(MAX_FIELD); // 2 bytes each: the cut lands on a boundary
        let c = cap_field(&long);
        assert!(c.len() < MAX_FIELD + 40, "{}", c.len());
        assert!(c.ends_with(&format!("…[truncated {} bytes]", long.len() - MAX_FIELD)));
        let odd = format!("a{}", "é".repeat(MAX_FIELD));
        assert!(cap_field(&odd).contains("…[truncated"));
    }
}

/// Re-review: the whole decision from the KMS part's result to the exit code, as `once` runs it.
#[cfg(test)]
mod exit_tests {
    use super::exit_code;
    use crate::watch_kms::outcome_of;
    use caphub_watch::alarm::{Alarm, AlarmId};

    fn alarm(id: AlarmId) -> Alarm {
        Alarm {
            id,
            subject: "s".into(),
            detail: "d".into(),
            halt: None,
        }
    }

    #[test]
    fn an_unverified_record_fails_the_run_never_exit_0_and_a_halt_still_wins() {
        // Unverified (an activated version without a pin), nothing else found: failed, exit 2.
        let o = outcome_of(
            Ok((3, 0, 3, true)),
            vec![],
            vec!["unverified: 1 record(s)".into()],
        );
        assert!(o.failed);
        assert_eq!(exit_code(&o.alarms, o.failed), 2);
        // An error part-way: the W-LED-9 found first is kept, exit 2.
        let o = outcome_of(
            Err("ledger: HTTP 500".into()),
            vec![alarm(AlarmId::Led9)],
            vec![],
        );
        assert!(o.failed && o.alarms.len() == 1);
        assert!(o.status.iter().any(|s| s.contains("could not run")));
        assert_eq!(exit_code(&o.alarms, o.failed), 2);
        // A HALT wins over a failed or unverified KMS part: exit 1.
        let o = outcome_of(Ok((3, 0, 2, true)), vec![alarm(AlarmId::Kms1)], vec![]);
        assert_eq!(exit_code(&o.alarms, o.failed), 1);
        // Verified and clean: 0 only with no alarm; an ordinary alarm: 3.
        let o = outcome_of(Ok((3, 0, 3, false)), vec![], vec!["ran".into()]);
        assert!(!o.failed);
        assert_eq!(exit_code(&o.alarms, o.failed), 0);
        assert_eq!(exit_code(&[alarm(AlarmId::Led9)], false), 3);
    }

    /// W-AWS-3/W-AWS-15 halt a box version while their id's action is ALARM: the halt scope
    /// decides (exit 1), not the id's action; without a scope they stay an alarm (exit 3).
    #[test]
    fn an_alarm_with_a_halt_scope_is_a_halt() {
        use super::{exit_code, is_halt};
        use caphub_watch::alarm::{Alarm, AlarmId, HaltScope};
        let mut a = Alarm {
            id: AlarmId::Aws15,
            subject: "event x".into(),
            detail: "CreateGrant".into(),
            halt: Some(HaltScope::BoxVersion("ab".repeat(48))),
        };
        assert!(is_halt(&a));
        assert_eq!(exit_code(std::slice::from_ref(&a), true), 1);
        a.halt = None;
        assert!(!is_halt(&a));
        assert_eq!(exit_code(&[a], false), 3);
    }

    #[test]
    fn day_starts_and_day_ranges() {
        use super::{day_start_ms, days_between, ymd};
        for ms in [0, 1_796_810_400_000, 1_709_251_199_000, 1_709_251_200_000] {
            let d = ymd(ms);
            let start = day_start_ms(d);
            assert!(start <= ms && ms < start + 86_400_000, "{ms}");
            assert_eq!(ymd(start), d);
        }
        // 2026-12-02 23:00 .. 2026-12-04 01:00 covers three days.
        let from = day_start_ms((2026, 12, 2)) + 23 * 3_600_000;
        let to = day_start_ms((2026, 12, 4)) + 3_600_000;
        assert_eq!(
            days_between(from, to).into_iter().collect::<Vec<_>>(),
            vec![(2026, 12, 2), (2026, 12, 3), (2026, 12, 4)]
        );
    }

    /// The same record delivered twice (or seen in the window and a historic day) is one record:
    /// never a "second CreateAlias".
    #[test]
    fn raw_records_are_deduplicated_by_event_id() {
        let r = |id: &str| serde_json::json!({"eventID": id});
        let out = super::dedupe_raw(vec![r("a"), r("b"), r("a"), serde_json::json!({})]);
        assert_eq!(out.len(), 3);
    }
}

/// The summary names what the KMS part ran: with the ledger leg, W-KMS-1..6 and the W-LED checks
/// it runs (W-LED-1, W-LED-9); without it, nothing (its status goes to not_run). A pre-ledger
/// coverage gap line keeps the leg "ran" and is a not_run line of its own.
#[cfg(test)]
mod ran_tests {
    use super::kms_ran;
    use crate::watch_kms::{before_ledger_status, LEDGER_LEG_DISABLED};

    #[test]
    fn the_ledger_leg_names_its_w_led_checks_in_ran() {
        let ran = vec!["ran".to_string()];
        assert_eq!(kms_ran(&ran), ["W-KMS-1..6", "W-LED-1", "W-LED-9"]);
        let gap = vec![
            "ran".to_string(),
            before_ledger_status(1_796_600_000_000, 5),
        ];
        assert_eq!(kms_ran(&gap), ["W-KMS-1..6", "W-LED-1", "W-LED-9"]);
        assert!(gap[1].contains("5 box/door event(s) before ledger_began_ms 1796600000000"));
        assert!(gap[1].contains("coverage gap"));
        assert!(kms_ran(&[LEDGER_LEG_DISABLED.to_string()]).is_empty());
        assert!(kms_ran(&["W-KMS-1..6 could not run: x".to_string()]).is_empty());
    }
}

/// Security review of ledger_began_ms: it may not lie after the read ledger's earliest record.
#[cfg(test)]
mod ledger_began_tests {
    use crate::watch_kms::check_ledger_began;

    #[test]
    fn ledger_began_after_the_ledgers_first_record_is_refused() {
        assert!(check_ledger_began(Some(100), Some(100)).is_ok());
        assert!(check_ledger_began(Some(99), Some(100)).is_ok());
        assert!(check_ledger_began(None, Some(100)).is_ok());
        assert!(check_ledger_began(Some(100), None).is_ok());
        let e = check_ledger_began(Some(101), Some(100)).unwrap_err();
        assert!(e.contains("after the ledger's earliest record"), "{e}");
    }
}

/// approved events.
#[cfg(test)]
mod approval_tests {
    use super::*;

    const E1: &str = "11111111-2222-3333-4444-555555555555";
    const E2: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const E3: &str = "99999999-8888-7777-6666-555555555555";

    fn al(id: AlarmId, ev: &str, halt: Option<HaltScope>) -> Alarm {
        Alarm {
            id,
            subject: format!("event {ev}"),
            detail: "d".into(),
            halt,
        }
    }

    fn ap(ids: &[&str]) -> Vec<ApprovedEvent> {
        ids.iter()
            .map(|i| ApprovedEvent {
                event_id: i.to_string(),
                mapping: "deploy 4ece4eb".into(),
            })
            .collect()
    }

    #[test]
    fn approved_alarm_and_switched_off_halt_pass_active_halt_and_others_stay() {
        let off = BTreeSet::from(["offpcr"]);
        let seen = BTreeSet::new();
        let alarms = vec![
            al(AlarmId::Aws13, E1, None), // ALARM: approved
            al(
                AlarmId::Aws3,
                E2,
                Some(HaltScope::BoxVersion("offpcr".into())),
            ), // switched off
            al(
                AlarmId::Aws3,
                E3,
                Some(HaltScope::BoxVersion("livepcr".into())),
            ), // active: HALT
            al(
                AlarmId::Aws3,
                "ffffffff-0000-0000-0000-000000000000",
                Some(HaltScope::BoxVersion("offpcr".into())),
            ), // unapproved
        ];
        let (kept, a) = apply_approvals(alarms, &ap(&[E1, E2, E3]), &seen, &off);
        assert_eq!(a.approved.len(), 2, "{a:?}");
        assert_eq!(a.approved[0]["event"], E1);
        assert_eq!(a.approved[1]["halt"], true);
        assert_eq!(a.refused.len(), 1);
        assert_eq!(a.refused[0]["event"], E3);
        assert!(a.stale.is_empty());
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().all(is_halt));
        assert_eq!(exit_code(&kept, false), EXIT_HALT);
    }

    #[test]
    fn halt_all_and_non_aws_alarms_are_never_approved() {
        let (off, seen) = (BTreeSet::from(["offpcr"]), BTreeSet::new());
        let alarms = vec![
            al(AlarmId::Aws3, E1, Some(HaltScope::All)),
            al(AlarmId::Kms1, E2, None),
            Alarm {
                id: AlarmId::Aws13,
                subject: format!("event {E3} x"), // not exactly the id
                detail: "d".into(),
                halt: None,
            },
        ];
        let (kept, a) = apply_approvals(alarms, &ap(&[E1, E2, E3]), &seen, &off);
        assert_eq!(kept.len(), 3);
        assert!(a.approved.is_empty());
        assert_eq!(a.refused.len(), 1);
        // E2 and E3 named no approvable alarm and are not in the window: stale.
        assert_eq!(a.stale, [E2, E3]);
    }

    /// Security review: an id CloudTrail delivered in differing copies is not the reviewed event.
    #[test]
    fn a_conflicting_copy_w_aws_9_blocks_every_approval_of_that_id() {
        let (off, seen) = (BTreeSet::from(["offpcr"]), BTreeSet::new());
        let alarms = vec![
            al(AlarmId::Aws13, E1, None),
            al(AlarmId::Aws9, E1, None),
            al(
                AlarmId::Aws3,
                E1,
                Some(HaltScope::BoxVersion("offpcr".into())),
            ),
            al(AlarmId::Aws13, E2, None),
        ];
        let (kept, a) = apply_approvals(alarms, &ap(&[E1, E2]), &seen, &off);
        assert_eq!(kept.len(), 3, "{kept:?}");
        assert!(kept.iter().all(|k| k.subject == format!("event {E1}")));
        assert_eq!(a.approved.len(), 1);
        assert_eq!(a.approved[0]["event"], E2);
        assert_eq!(a.refused.len(), 3);
        assert_eq!(exit_code(&kept, false), EXIT_HALT);
    }

    #[test]
    fn stale_is_unseen_only_and_empty_list_changes_nothing() {
        let off = BTreeSet::new();
        let seen = BTreeSet::from([E1]);
        let (kept, a) = apply_approvals(vec![], &ap(&[E1, E2]), &seen, &off);
        assert!(kept.is_empty());
        assert_eq!(a.stale, [E2]);
        let alarms = vec![
            al(AlarmId::Aws13, E1, None),
            al(AlarmId::Aws3, E2, Some(HaltScope::All)),
        ];
        let (kept, a) = apply_approvals(alarms, &[], &seen, &off);
        assert_eq!(kept.len(), 2);
        assert!(a.approved.is_empty() && a.refused.is_empty() && a.stale.is_empty());
    }

    #[test]
    fn malformed_unmapped_or_duplicate_entries_refuse_the_run() {
        assert!(check_approvals(&ap(&[E1, E2])).is_ok());
        assert!(check_approvals(&[]).is_ok());
        for bad in [
            ap(&["11111111-2222-3333-4444-55555555555"]),
            ap(&["11111111-2222-3333-4444-55555555555G"]),
            ap(&["AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"]),
            ap(&[E1, E1]),
            vec![ApprovedEvent {
                event_id: E1.into(),
                mapping: "  ".into(),
            }],
        ] {
            assert!(check_approvals(&bad).is_err(), "{bad:?}");
        }
    }
}

// The CLI tests' signed release-log fixture (throwaway ML-DSA keys, a throwaway log root), for the
// W-REL-8 chain below. Test builds only: nothing of it reaches the shipped binary.
#[cfg(test)]
#[path = "../tests/common/devroot.rs"]
mod devroot_fixture;

/// W-REL-8, the full chain: a SIGNED, activated box release naming its config in a log under
/// a throwaway (prod-like, non-dev-only) trust root names a box config whose aws.roots_pem adds "the
/// gate's CA" (the throwaway vectors/devroot root) to Amazon Root CA 1-4. The release tool refuses
/// such a config at draft time, so the fixture writes the release body directly.
#[cfg(test)]
mod rel8_tests {
    use super::devroot_fixture::{amazon_roots_pem, aws_box_config, mirror_cfg, PCR};
    use super::{box_config_for_live, judge_box_config};
    use caphub_watch::alarm::AlarmId;
    use pb_formats::common::Hash32;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "caphub-rel8-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn gate_ca() -> String {
        std::fs::read_to_string(format!(
            "{}/../caphub-verify/tests/vectors/devroot/root.pem",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    /// `aws_box_config(root)` with aws.roots_pem replaced by `roots`.
    fn with_roots(root: &str, roots: String) -> Vec<u8> {
        let mut v: serde_json::Value = serde_json::from_slice(&aws_box_config(root)).unwrap();
        v["aws"]["roots_pem"] = roots.into();
        serde_json::to_vec(&v).unwrap()
    }

    /// Signed log -> load_log under its trust root -> box_config_for_live -> judge_box_config.
    fn chain(
        name: &str,
        cfg: impl FnOnce(&str) -> Vec<u8>,
    ) -> (Hash32, Option<caphub_watch::alarm::Alarm>) {
        let d = tmp(name);
        let (root, bc) = mirror_cfg(&d.join("log"), &hex::encode(PCR), true, None, None, cfg);
        let rep =
            caphub_verify::cli::load_log(&d.join("log"), &root).expect("the signed log verifies");
        let none: &[(&str, &str)] = &[];
        let (sha, dev13) = box_config_for_live(&rep, none).unwrap();
        assert!(dev13, "the release names its config");
        assert_eq!(sha, Hash32::of(&bc).0, "the live release's signed config");
        let (att, alarm) = judge_box_config(&Hash32(root.clone()), &bc, &sha, dev13).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        (att.sha256, alarm)
    }

    #[test]
    fn formats_71_194_gate_ca_in_a_live_signed_config_raises_w_rel_8() {
        let (att, alarm) = chain("gate", |r| {
            with_roots(r, format!("{}{}", amazon_roots_pem(), gate_ca()))
        });
        let alarm = alarm.expect("W-REL-8");
        assert_eq!(alarm.id, AlarmId::Rel8);
        assert_eq!(alarm.id.code(), "W-REL-8");
        assert!(
            alarm.detail.contains("box config refused"),
            "{}",
            alarm.detail
        );
        // The run goes on, judged by the root rule alone: the attestation root is still AWS's.
        assert_eq!(att.0, caphub_verify::attestation::AWS_NITRO_ROOT_G1_SHA256);
        // The gate's CA alone, instead of the Amazon roots: the same.
        let (_, alarm) = chain("gate-only", |r| with_roots(r, gate_ca()));
        assert_eq!(alarm.map(|a| a.id), Some(AlarmId::Rel8));
    }

    #[test]
    fn formats_71_194_exactly_amazon_root_ca_1_4_raises_nothing() {
        let (att, alarm) = chain("amazon", aws_box_config);
        assert!(alarm.is_none(), "{alarm:?}");
        assert_eq!(att.0, caphub_verify::attestation::AWS_NITRO_ROOT_G1_SHA256);
    }

    #[test]
    fn formats_71_194_gate_ca_is_fine_under_the_devonly_root() {
        // Keyed on the trust root. A signed fixture log cannot have the dev-only root (it is entry 1's
        // hash), so this case calls the seam directly with the dev-only root.
        // Test data only (no library constant holds the dev-only root).
        let devonly =
            Hash32("37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4".into());
        assert!(
            !pb_releaselog::is_dev_log(&devonly),
            "this build has no dev-only log"
        );
        let bc = with_roots(&devonly.0, format!("{}{}", amazon_roots_pem(), gate_ca()));
        // PERMANENT NEGATIVE: this build gives the dev-only log's root nothing.
        let r = judge_box_config(&devonly, &bc, &Hash32::of(&bc).0, true);
        assert!(r.is_err() || r.as_ref().unwrap().1.is_some(), "{r:?}");
        // And an earlier release's config (pin table) never raises W-REL-8; a non-AWS attestation root off
        // dev-only is refused outright either way.
        let pre = serde_json::to_vec(&serde_json::json!({"ledger": {}})).unwrap();
        let tr = Hash32::of(b"prod-like");
        assert!(judge_box_config(&tr, &pre, "x", false).unwrap().1.is_none());
        let mut v: serde_json::Value = serde_json::from_slice(&aws_box_config(&tr.0)).unwrap();
        v["attestation"]["root_pem"] = gate_ca().into();
        let bad = serde_json::to_vec(&v).unwrap();
        assert!(judge_box_config(&tr, &bad, "x", true).is_err());
        assert!(judge_box_config(&tr, &bad, "x", false).is_err());
    }
}

#[cfg(test)]
mod too_old_tests {
    use super::devroot_fixture::{mirror, mirror_later_format, PCR};
    use super::{read_log, EXIT_READER_TOO_OLD};

    #[test]
    fn a_log_with_a_genuine_entry_this_watcher_cannot_read_ends_with_its_own_exit_code() {
        let d = std::env::temp_dir().join(format!("caphub-too-old-{}", std::process::id()));
        let later = mirror_later_format(&d.join("later"), &["engineer-1", "engineer-2"]);
        assert_eq!(
            read_log(&d.join("later"), &later).map(|r| r.err()),
            Ok(Some(EXIT_READER_TOO_OLD))
        );
        // Too few signatures: the log is read, and the entry is W-REL-9, not a junk object.
        let one = mirror_later_format(&d.join("one"), &["engineer-1"]);
        let (rep, _) = read_log(&d.join("one"), &one).unwrap().unwrap();
        let ids: Vec<String> = caphub_watch::rel_checks::from_report(&rep)
            .iter()
            .map(|a| format!("{:?}", a.id))
            .collect();
        assert!(ids.contains(&"Rel9".to_string()), "{ids:?}");
        // A readable log, and one that does not verify at all.
        let ok = mirror(&d.join("ok"), &hex::encode(PCR));
        assert!(read_log(&d.join("ok"), &ok).unwrap().is_ok());
        assert!(read_log(&d.join("ok"), &"ab".repeat(32)).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }
}

#[cfg(test)]
mod integration_tests {
    use super::devroot_fixture::{integration, signed_log, DAY, T0};
    use super::{integration_status, read_log};
    use pb_formats::common::{Exchange, Hash32};
    use pb_formats::releaselog::EntryBody;

    const ENG: [&str; 2] = ["engineer-1", "engineer-2"];
    const MGR: [&str; 2] = ["manager-1", "manager-2"];

    type Body = (EntryBody, Vec<&'static str>, i64);

    fn status(name: &str, bodies: Vec<Body>) -> Vec<String> {
        let d = std::env::temp_dir().join(format!("caphub-integ-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let root = signed_log(&d, bodies);
        let (rep, stored) = read_log(&d, &root).unwrap().unwrap();
        let lines = integration_status(&rep, &stored, &root).unwrap();
        std::fs::remove_dir_all(d).unwrap();
        lines
    }

    fn published(exchange: Exchange, host: &str, at: i64) -> Body {
        let body = EntryBody::Integration {
            integration: integration(exchange, &[host]),
        };
        (body, ENG.to_vec(), at)
    }

    fn passed(release_seq: u64, at: i64) -> Body {
        let body = EntryBody::StagingPassed {
            release_seq,
            report_sha256: Hash32::of(b"report"),
        };
        (body, vec!["staging-runner"], at)
    }

    fn activated(integration_seq: u64, at: i64) -> Body {
        let body = EntryBody::IntegrationActivation {
            integration_seq,
            fast_lane: false,
            reason: None,
        };
        (body, MGR.to_vec(), at)
    }

    #[test]
    fn a_published_integration_is_named_until_it_is_activated() {
        assert!(status("none", vec![]).is_empty());
        let mut log = vec![published(Exchange::Bybit, "api.bybit.example", T0)];
        let waits = |staging: &str| {
            format!("bybit: entry 2 published 2026-11-30 00:53 UTC, NOT ACTIVATED, without the fast lane not before 2026-12-14 00:53 UTC, staging {staging}, hosts api.bybit.example")
        };
        assert_eq!(status("published", log.clone()), [waits("not passed")]);
        log.push(passed(2, T0 + DAY));
        assert_eq!(status("staged", log.clone()), [waits("passed")]);
        // An activation readers refuse changes nothing.
        let mut early = log.clone();
        early.push(activated(2, T0 + 2 * DAY));
        assert_eq!(status("early", early), [waits("passed")]);
        log.push(activated(2, T0 + 15 * DAY));
        let in_force = "bybit: entry 2 in force since 2026-12-15 00:53 UTC (activated at seq 4), hosts api.bybit.example";
        assert_eq!(status("activated", log.clone()), [in_force]);
        // A new one next to it. Its stored time is before that of an earlier key, so it counts from there.
        log.push(published(Exchange::Bybit, "api2.bybit.example", T0));
        assert_eq!(
            status("next", log),
            [
                in_force,
                "bybit: entry 5 published 2026-12-15 00:53 UTC, NOT ACTIVATED, without the fast lane not before 2026-12-29 00:53 UTC, staging not passed, hosts api2.bybit.example"
            ]
        );
    }
}

#[cfg(test)]
mod devonly_flag_tests {
    use super::{devonly_only, is_devonly_root, publog};
    use clap::ValueEnum;

    /// The dev-only flags exist, but every log this build knows refuses them, including any log
    /// added later.
    #[test]
    fn every_known_log_refuses_the_dev_only_flags() {
        for log in publog::Log::value_variants() {
            assert!(!is_devonly_root(*log), "{log:?}");
            for flag in ["--aws-endpoint", "--box-config-pin-file"] {
                let e = devonly_only(*log, flag).unwrap_err();
                assert!(e.contains(flag), "{log:?} {flag}: {e}");
            }
        }
    }
}
