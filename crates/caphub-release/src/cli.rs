//! `caphub sign …`: the release tooling's command line. The `caphub` binary (cli-verify's) wires
//! [`SignCmd`] in as `Sign` and calls [`run`].
//!
//! The flow for every entry but genesis: `draft` (from a fresh read of the log) → `add` on each
//! signer's machine → `check` → `publish`. Exit codes, the same as `caphub verify`: 0 done,
//! 1 refused (readers would not apply it), 2 could not run (usage, I/O, bad input; never a pass),
//! 3 re-sign needed (another valid entry landed first; the rebased draft was written), 9 an off switch that may
//! not reach every box.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use pb_formats::releaselog::{BuildManifest, EntryBody, KeySetMember, LogEntry, SigAlg};
use pb_formats::{B64u, Hash32};

use crate::keys::{ExternalSigner, Signer, SoftwareKey};
use crate::kinds::{self, LogName, RefKind, ReleaseInput};
use crate::log::LogView;
use crate::pins::{self, Env};
use crate::publish::{publish, PublishError, Published};
use crate::s3store::S3Store;
use crate::store::{now_ms, LocalStore, ObjectStore};
use crate::{draft, genesis, keys, relfiles};
use caphub_s3::client::{Addressing, Creds, S3Client, S3Config};

pub const EXIT_REFUSED: u8 = 1;
pub const EXIT_ERROR: u8 = 2;
pub const EXIT_RESIGN: u8 = 3;
/// An off switch that may not reach every box: an entry before it cannot be read here and may be genuine.
pub const EXIT_HALT_PARTIAL: u8 = 9;

#[derive(Debug, Subcommand)]
pub enum SignCmd {
    /// Make a software ML-DSA-65 key: the primary key file and its USB backup (both 0600, never inside
    /// a git work tree). Prints the key-set member line to add to a key set.
    Keygen {
        /// Key-set member id, e.g. engineer-1.
        #[arg(long)]
        id: String,
        /// Role of the member line printed (engineer, manager, staging_runner, watcher_off).
        #[arg(long)]
        role: String,
        #[arg(long)]
        out: PathBuf,
        /// The backup copy (the USB stick).
        #[arg(long)]
        backup: PathBuf,
    },
    /// Draft entry 1 of a new log: a key set (JSON array of key-set members) with a random log_id.
    /// It must include staging_runner and watcher_off members; 2 of its managers sign it.
    Genesis {
        #[arg(long)]
        members: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Check a signed entry 1 and write its trust-root file (never over an existing one). Staging and
    /// production trust roots come only from the managers' ceremony and a reviewed merge request.
    GenesisFinish {
        #[arg(long)]
        draft: PathBuf,
        /// release/trust-root.dev.sha256 (log `dev`) or release/trust-root.sha256.
        #[arg(long)]
        trust_root_out: PathBuf,
        #[arg(long = "log", value_parser = ["prod", "dev"])]
        log_name: String,
        /// Confirms this is the managers' genesis ceremony (required for the prod log).
        #[arg(long)]
        ceremony: bool,
    },
    /// Draft the next entry from a fresh read of the log.
    Draft {
        #[command(flatten)]
        log: LogArgs,
        #[arg(long)]
        out: PathBuf,
        #[command(subcommand)]
        kind: DraftKind,
    },
    /// Sign a draft as one key-set member (alias: approve).
    #[command(alias = "approve")]
    Add {
        #[arg(long)]
        draft: PathBuf,
        /// SHA-256 of the draft's signing bytes, as the drafter printed it and handed it over outside
        /// this tool (e.g. read out in the call). Nothing is signed unless it matches.
        #[arg(long)]
        expect_signing_sha256: String,
        /// The log, for the key set in force (not needed for entry 1, which carries its own).
        #[command(flatten)]
        log: OptLogArgs,
        #[command(flatten)]
        key: KeyArgs,
        /// A box Release's box config (the file whose SHA-256 is body.box_config_sha256): REQUIRED
        /// for such a Release and refused for every other entry. Off the dev-only log it must pass
        /// the shared box-config rule and hold exactly Amazon Root CA 1-4.
        #[arg(long)]
        box_config: Option<PathBuf>,
    },
    /// Would readers apply this draft now? (A dry-run through pb-releaselog.)
    Check {
        #[arg(long)]
        draft: PathBuf,
        #[command(flatten)]
        log: LogArgs,
        /// As for `add`: a box Release's box config, required for one, refused otherwise.
        #[arg(long)]
        box_config: Option<PathBuf>,
    },
    /// Upload a signed draft. On "re-sign needed" the rebased draft is written to
    /// --resign-out and the exit code is 3.
    Publish {
        #[arg(long)]
        draft: PathBuf,
        #[command(flatten)]
        log: LogArgs,
        #[arg(long)]
        resign_out: PathBuf,
    },
    /// Archive an activated box version's attestation at attestations/<pcr0>.json:
    /// the exact COSE_Sign1 document (from the box at activation, or pb-ledger's stored box-attest,
    /// as stored) is wrapped, checked exactly as `caphub verify` checks it against a fresh read of the
    /// log, and written to --out and/or uploaded create-only (--upload; every upload needs the
    /// user's explicit yes: the files are permanent).
    ArchiveAttestation {
        /// The raw COSE_Sign1 attestation document bytes.
        #[arg(long)]
        document: PathBuf,
        /// The Activation entry of the document's PCR0 in the log.
        #[arg(long)]
        activation_seq: u64,
        /// Refuse unless the document binds this TLS SPKI SHA-256 (64 hex).
        #[arg(long)]
        expect_tls_spki: Option<String>,
        /// Refuse unless the finished file has this SHA-256 (64 hex): pins a reviewed file.
        #[arg(long)]
        expect_sha256: Option<String>,
        /// Informational (Unix ms); default now.
        #[arg(long)]
        captured_at: Option<i64>,
        /// Informational: "activation" or "backfill pb-ledger 19.5" (printable ASCII, <= 64).
        #[arg(long, default_value = "backfill pb-ledger 19.5")]
        captured_by: String,
        #[command(flatten)]
        log: LogArgs,
        /// Write the file here (never over an existing file).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Upload it to the store, create-only.
        #[arg(long)]
        upload: bool,
    },
    /// Write a ledger pin file for a reviewed release.
    #[command(subcommand)]
    Pin(PinCmd),
}

#[derive(Debug, Args)]
pub struct LogArgs {
    /// The release-log store: `s3://<bucket>` (the authoritative log), or a local mirror directory
    /// (index.json + entries/; tests and the local stack).
    #[arg(long)]
    pub store: String,
    #[command(flatten)]
    pub s3: S3Args,
    /// Pinned hash (64 hex) of entry 1 (release/trust-root.sha256 or trust-root.dev.sha256).
    #[arg(long)]
    pub trust_root: String,
}

/// Where an `s3://` store lives. Credentials come from the environment (AWS_ACCESS_KEY_ID, …;
/// e.g. a Roles Anywhere session); without them, reads are anonymous and writes are refused.
#[derive(Debug, Args, Clone)]
pub struct S3Args {
    /// S3 endpoint; default https://s3.<region>.amazonaws.com.
    #[arg(long)]
    pub s3_endpoint: Option<String>,
    /// AWS region; default $AWS_REGION.
    #[arg(long)]
    pub s3_region: Option<String>,
    /// Path-style URLs (the local stack).
    #[arg(long)]
    pub s3_path_style: bool,
    /// Allow an http:// endpoint (the local stack only).
    #[arg(long)]
    pub s3_allow_http: bool,
}

#[derive(Debug, Args)]
pub struct OptLogArgs {
    /// The log bucket (always; for entry 1 it must be empty): `s3://<bucket>` or a mirror directory.
    #[arg(long)]
    pub store: Option<String>,
    #[command(flatten)]
    pub s3: S3Args,
    /// Needed for every entry but entry 1.
    #[arg(long, requires = "store")]
    pub trust_root: Option<String>,
}

#[derive(Debug, Args)]
pub struct KeyArgs {
    /// A software key file (from `keygen`).
    #[arg(long, conflicts_with = "external")]
    pub key: Option<PathBuf>,
    /// Sign with --key as this member id instead of the id in the key file: for a key the key set
    /// lists as both an engineer and a manager. That member must hold this key.
    #[arg(long = "as", requires = "key", conflicts_with = "external")]
    pub as_id: Option<String>,
    /// A signer program: reads the signing bytes on stdin, prints a base64url signature.
    #[arg(long, requires = "id")]
    pub external: Option<PathBuf>,
    /// Arguments for the signer program (repeatable).
    #[arg(long = "external-arg", allow_hyphen_values = true)]
    pub external_args: Vec<String>,
    /// The member id the external signer signs as (only with --external; a key file signs as its
    /// own id, or as --as).
    #[arg(long, requires = "external", conflicts_with = "key")]
    pub id: Option<String>,
    /// Seconds the external signer may take (a hardware key waits for a touch).
    #[arg(long, default_value_t = 300)]
    pub external_timeout_secs: u64,
}

#[derive(Debug, Subcommand)]
pub enum DraftKind {
    /// A release from reproducible-build manifests.
    Release {
        #[arg(long)]
        component: String,
        #[arg(long)]
        version: String,
        /// SHA-256 (64 hex) of the source archive.
        #[arg(long)]
        source_sha256: String,
        /// build-<log>.json of each image (repeatable).
        #[arg(long = "manifest", required = true)]
        manifests: Vec<PathBuf>,
        /// The enclave image whose PCR0–2 the release names (the box).
        #[arg(long)]
        enclave_image: Option<String>,
        #[arg(long)]
        build_record: Option<String>,
        #[arg(long, value_parser = ["prod", "dev"])]
        log_name: String,
        /// The committed release/box-config.<log>.json at the release commit.
        #[arg(long)]
        box_config: PathBuf,
        /// A build manifest of the last activated release of this component, when there is one:
        /// the new mode A key list must extend its list.
        #[arg(long)]
        previous_manifest: Option<PathBuf>,
        /// box-main.<arch>.json (a BoxMain) from the box build. Required for a box
        /// release, refused for any other.
        #[arg(long)]
        box_main: Option<PathBuf>,
    },
    RunStaging {
        /// The release or integration entry.
        #[arg(long)]
        release_seq: u64,
    },
    RunProduction {
        #[arg(long)]
        release_seq: u64,
    },
    WatcherVersion {
        #[arg(long)]
        release_seq: u64,
    },
    StagingPassed {
        /// The release or integration entry.
        #[arg(long)]
        release_seq: u64,
        /// The staging runner's report (its SHA-256 goes in the entry).
        #[arg(long)]
        report: PathBuf,
    },
    /// Activate an enclave release (PCR0 from its release entry). Normal: 2 of 3 managers after 14
    /// days; --fast-lane: also 2 of 3 engineers, with a reason.
    Activate {
        #[arg(long)]
        release_seq: u64,
        #[arg(long)]
        fast_lane: bool,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Off switch: all | exchange:<name> | tenant:<hex> | account:<hex> | identity:<hex> | box-version:<pcr0>.
    Off {
        #[arg(long)]
        scope: String,
        #[arg(long)]
        reason_code: String,
    },
    On {
        #[arg(long)]
        scope: String,
    },
    /// A new key set (JSON array of members) replacing the one in force.
    Keyset {
        #[arg(long)]
        members: PathBuf,
    },
    ServerEnroll {
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        ip: String,
        /// base64url public key.
        #[arg(long)]
        public_key: String,
    },
    ServerRevoke {
        #[arg(long)]
        server_id: String,
    },
    BreakGlass {
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        minutes: u32,
        #[arg(long)]
        reason: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum PinCmd {
    /// release/ledger-root-key.<env>.json from the KMS root key's public key (raw or DER SPKI).
    RootKey {
        #[arg(long, value_parser = ["local", "dev", "staging", "prod"])]
        env: String,
        #[arg(long)]
        public_key: PathBuf,
        #[arg(long)]
        kms_key_arn: String,
        /// SHA-256 (64 hex) of the raw root public key, read from the operations account out of
        /// band: the pin is written only if the key file matches it.
        #[arg(long)]
        expect_root_key_id: String,
        /// Rotation: the committed pin; the new key is appended from --from-epoch.
        #[arg(long, requires = "from_epoch")]
        previous: Option<PathBuf>,
        #[arg(long, requires = "previous")]
        from_epoch: Option<u64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// release/ledger-anchor.<env>.json for the anchor contract (EIP-55 address). With --previous and
    /// --from-epoch, a rotation: the committed pin plus the new contract from that epoch.
    Anchor {
        #[arg(long, value_parser = ["local", "dev", "staging", "prod"])]
        env: String,
        #[arg(long)]
        contract: String,
        #[arg(long, requires = "from_epoch")]
        previous: Option<PathBuf>,
        #[arg(long, requires = "previous")]
        from_epoch: Option<u64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// release/box-config.<log>.json from a draft: checked and written canonical. With
    /// --previous (the committed file), the mode A key list must extend it.
    BoxConfig {
        #[arg(long, value_parser = ["prod", "dev"])]
        log: String,
        /// The trust root (64 hex) of the log this config is for: the shared box-config rule
        /// (pb_releaselog::box_config_refusal) is keyed on it, never on --log.
        #[arg(long)]
        trust_root: String,
        #[arg(long)]
        draft: PathBuf,
        #[arg(long)]
        previous: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// release/historic-certs.<log>.json: the --previous file's entries plus each
    /// --cert (DER file) and --cert-sha256.
    HistoricCerts {
        #[arg(long, value_parser = ["prod", "dev"])]
        log: String,
        #[arg(long)]
        previous: Option<PathBuf>,
        #[arg(long = "cert")]
        certs: Vec<PathBuf>,
        #[arg(long = "cert-sha256")]
        cert_sha256: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
}

fn log_name(s: &str) -> LogName {
    if s == "prod" {
        LogName::Prod
    } else {
        LogName::Dev
    }
}

fn read_file(p: &Path) -> Res<Vec<u8>> {
    std::fs::read(p).map_err(|e| err(format!("{}: {e}", p.display())))
}

/// staging-package gate for `sign add` / `sign check` (the signing command):
/// a box Release is signed only with its box config in hand, and only if that config passes the
/// shared rule and pins exactly Amazon Root CA 1-4 (compiled into caphub-verify) off the dev-only log.
/// An unreadable file is an error (exit 2); every mismatch or refusal is REFUSED (exit 1).
fn box_config_gate(body: &EntryBody, trust_root: &str, box_config: Option<&Path>) -> Res<()> {
    let bytes = box_config.map(read_file).transpose()?;
    let root = root_of(trust_root)?;
    caphub_verify::awsroots::release_box_config_gate(body, &root, bytes.as_deref()).map_err(refused)
}

/// Printable text from untrusted input: cli-verify's own sanitiser, so both commands print alike.
fn clean(s: &dyn std::fmt::Display) -> String {
    caphub_verify::cli::clean(s)
}

type Res<T> = Result<T, (u8, String)>;

fn err<E: std::fmt::Display>(e: E) -> (u8, String) {
    (EXIT_ERROR, clean(&e))
}

fn refused<E: std::fmt::Display>(e: E) -> (u8, String) {
    (EXIT_REFUSED, clean(&e))
}

fn root_of(s: &str) -> Res<Hash32> {
    let r = Hash32(s.trim().to_string());
    if r.is_valid() {
        Ok(r)
    } else {
        Err(err("--trust-root must be 64 lowercase hex characters"))
    }
}

/// `s3://<bucket>` or a mirror directory.
fn open_store(store: &str, s3: &S3Args) -> Res<Box<dyn ObjectStore>> {
    let Some(bucket) = store.strip_prefix("s3://") else {
        // Fail closed: a mistyped URL must never become a new, empty local "bucket" (an empty
        // store would let an entry 1 be signed for a bucket that holds a log).
        if store.contains("::")
            || store.contains("://")
            || store.to_ascii_lowercase().starts_with("s3:")
        {
            return Err(err(format!(
                "{store:?}: use s3://<bucket> or an existing mirror directory"
            )));
        }
        if !Path::new(store).is_dir() {
            return Err(err(format!("{store}: no such mirror directory")));
        }
        return Ok(Box::new(LocalStore::open(Path::new(store)).map_err(err)?));
    };
    let region = match s3
        .s3_region
        .clone()
        .or_else(|| std::env::var("AWS_REGION").ok())
    {
        Some(r) => r,
        None => return Err(err("--s3-region or AWS_REGION is needed")),
    };
    Ok(Box::new(S3Store::new(s3_client(bucket, &region, s3)?)))
}

/// An S3 client for `bucket` (credentials from the environment).
fn s3_client(bucket: &str, region: &str, s3: &S3Args) -> Res<S3Client> {
    let endpoint = s3
        .s3_endpoint
        .clone()
        .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
    let mut cfg = S3Config::new(&endpoint, region, bucket.trim_end_matches('/'));
    if s3.s3_path_style {
        cfg.addressing = Addressing::Path;
    }
    cfg.allow_plain_http = s3.s3_allow_http;
    cfg.creds = Creds::from_env();
    S3Client::new(cfg).map_err(err)
}

/// What to say of an off switch while the log holds an entry that only newer readers may act on.
pub(crate) fn partial_off(v: &LogView, body: &EntryBody) -> Option<String> {
    if !matches!(body, EntryBody::OffSwitch { .. }) {
        return None;
    }
    let (key, hash) = v.unsettled()?.into_iter().next()?;
    Some(format!(
        "THIS OFF SWITCH MAY NOT REACH EVERY BOX: {key} (stored sha256 {}) IS SIGNED BY ONE KEY AND CANNOT BE READ BY THIS PROGRAM. THE PRIVATE HALT COMMAND COVERS THE REST.",
        hash.0
    ))
}

/// The end of a command that did its part: an off switch that may miss a box never exits 0.
fn finish(partial: Option<String>) -> Res<()> {
    let Some(line) = partial else {
        return Ok(());
    };
    println!("{line}");
    Err((EXIT_HALT_PARTIAL, "see the last line above".into()))
}

/// Refuses a body this log does not admit (kinds::admission), judged on the readers'
/// whole-log report of the log as read now. An off switch is never refused: `partial_off` says what it may miss.
fn admit(v: &LogView, body: &EntryBody) -> Res<()> {
    if matches!(body, EntryBody::OffSwitch { .. }) {
        return Ok(());
    }
    if let Some(bad) = v.unsettled() {
        let allowed = match body {
            EntryBody::VoidEntry { stored_sha256, .. } => {
                bad.iter().any(|(_, h)| h == stored_sha256)
            }
            // The way to take a stolen key out while its thief keeps writing.
            EntryBody::KeySet { .. } => true,
            _ => false,
        };
        if !allowed {
            let (key, hash) = &bad[bad.len() - 1];
            return Err(refused(format!(
                "REFUSED: {key} (stored sha256 {}) is signed by one key and cannot be read by this program: only off switches and new key sets are signed until a void_entry naming it has landed (2 engineers or 2 managers)",
                hash.0
            )));
        }
    } else if matches!(body, EntryBody::VoidEntry { .. }) {
        return Err(refused(
            "nothing to declare void: every signed entry of this log is readable here",
        ));
    }
    if let EntryBody::RunStaging { release_seq } = body {
        // An integration holds no images, so no dev_passed can match it.
        if kinds::is_integration(v, *release_seq) {
            return Ok(());
        }
    }
    let report = v.report().map_err(err)?;
    kinds::admission(&report, body).map_err(refused)
}

fn view(a: &LogArgs) -> Res<(Box<dyn ObjectStore>, Hash32, LogView)> {
    let root = root_of(&a.trust_root)?;
    let store = open_store(&a.store, &a.s3)?;
    let v = LogView::read(&store.as_ref(), &root).map_err(err)?;
    for al in v.alarms().iter().take(20) {
        eprintln!("ALARM: {}", clean(al));
    }
    Ok((store, root, v))
}

fn read_json<T: serde::de::DeserializeOwned>(p: &Path) -> Res<T> {
    let raw = std::fs::read(p).map_err(|e| err(format!("{}: {e}", p.display())))?;
    serde_json::from_slice(&raw).map_err(|e| err(format!("{}: {e}", p.display())))
}

/// Create-only upload of an archive. An s3:// store takes `If-None-Match: *`; a mirror directory gets
/// `<dir>/attestations/<pcr0>.json` (the layout `caphub verify` reads). An existing object counts as
/// done only if it is byte-identical.
fn upload_archive(
    store: &dyn ObjectStore,
    store_arg: &str,
    a: &crate::archive::Archived,
) -> Res<()> {
    if !store_arg.starts_with("s3://") {
        let dir = Path::new(store_arg).join("attestations");
        std::fs::create_dir_all(&dir).map_err(|e| err(format!("{}: {e}", dir.display())))?;
        let p = Path::new(store_arg).join(&a.key);
        return match std::fs::symlink_metadata(&p) {
            Ok(m) if !m.file_type().is_file() => Err(refused(format!(
                "{} exists and is not a regular file",
                a.key
            ))),
            Ok(m) if m.len() != a.bytes.len() as u64 => {
                Err(refused(format!("{} already holds a different file", a.key)))
            }
            Ok(_) if read_file(&p)? == a.bytes => {
                println!("{} already holds exactly this file", a.key);
                Ok(())
            }
            Ok(_) => Err(refused(format!("{} already holds a different file", a.key))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                write_new(&p, &a.bytes)?;
                println!("uploaded {}", a.key);
                Ok(())
            }
            Err(e) => Err(err(format!("{}: {e}", p.display()))),
        };
    }
    match store.put_archive_if_absent(&a.key, &a.bytes).map_err(err)? {
        crate::store::ArchivePut::Created => {
            println!("uploaded {}", a.key);
            Ok(())
        }
        crate::store::ArchivePut::AlreadySame => {
            println!("{} already holds exactly this file", a.key);
            Ok(())
        }
        crate::store::ArchivePut::Conflict => {
            Err(refused(format!("{} already holds a different file", a.key)))
        }
    }
}

/// Never overwrite: every file this tool writes is a new artefact.
fn write_new(p: &Path, bytes: &[u8]) -> Res<()> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(p)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| err(format!("{}: {e}", p.display())))
}

/// A pin goes only to the file named for its environment (release/ledger-*.<env>.json).
fn pin_name(out: &Path, want: &str) -> Res<()> {
    if out.file_name().and_then(|n| n.to_str()) == Some(want) {
        Ok(())
    } else {
        Err(refused(format!(
            "this pin is written to a file named {want}"
        )))
    }
}

/// Write a rebased draft to `p`, replacing only an older UNSIGNED draft (never a link, a key or
/// any other file a typo might name).
fn replace_unsigned_draft(p: &Path, e: &LogEntry) -> Res<()> {
    match std::fs::symlink_metadata(p) {
        Err(_) => return write_draft(p, e),
        Ok(m) if !m.file_type().is_file() => {
            return Err(err(format!("{} is not a regular file", p.display())))
        }
        Ok(_) => {}
    }
    match draft::read(p) {
        Ok(old) if old.signatures.is_empty() => draft::write(p, e).map_err(err),
        _ => Err(err(format!(
            "{} exists and is not an unsigned draft; choose another --resign-out",
            p.display()
        ))),
    }
}

fn write_draft(p: &Path, e: &LogEntry) -> Res<()> {
    write_new(p, &draft::bytes(e).map_err(err)?)
}

pub fn run(cmd: SignCmd) -> ExitCode {
    match run_inner(cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
pub(crate) fn run_for_test(cmd: SignCmd) -> Res<()> {
    run_inner(cmd)
}

fn run_inner(cmd: SignCmd) -> Res<()> {
    match cmd {
        SignCmd::Keygen {
            id,
            role,
            out,
            backup,
        } => {
            let role: pb_formats::releaselog::Role =
                serde_json::from_value(serde_json::Value::String(role.clone()))
                    .map_err(|_| err(format!("unknown role {role:?}")))?;
            let k = keys::keygen(&id, &out, &backup).map_err(err)?;
            let m = KeySetMember {
                id,
                role,
                alg: SigAlg::MlDsa65,
                public_key: B64u::encode(k.public_key()),
            };
            println!("{}", serde_json::to_string(&m).expect("serializes"));
            Ok(())
        }
        SignCmd::Genesis { members, out } => {
            let members: Vec<KeySetMember> = read_json(&members)?;
            let g = genesis::draft(members, now_ms()).map_err(refused)?;
            write_draft(&out, &g)?;
            println!(
                "entry 1 drafted with log_id {}; 2 of its managers sign it with `caphub sign add`",
                g.log_id.0
            );
            println!("signing bytes SHA-256: {}", draft::summary(&g).1 .0);
            Ok(())
        }
        SignCmd::GenesisFinish {
            draft: d,
            trust_root_out,
            log_name,
            ceremony,
        } => {
            // `dev` → trust-root.dev.sha256; the staging + production log → trust-root.sha256, made
            // only in the managers' ceremony (and landed by a reviewed merge request).
            let want = if log_name == "prod" {
                "trust-root.sha256"
            } else {
                "trust-root.dev.sha256"
            };
            if trust_root_out.file_name().and_then(|n| n.to_str()) != Some(want) {
                return Err(refused(format!(
                    "the {log_name} trust root is written to a file named {want}"
                )));
            }
            if log_name == "prod" && !ceremony {
                return Err(refused("the staging + production trust root is made only in the managers' genesis ceremony (--ceremony)"));
            }
            let g = draft::read(&d).map_err(err)?;
            let root = genesis::check(&g).map_err(refused)?;
            genesis::write_trust_root(&trust_root_out, &root).map_err(err)?;
            println!("trust root {}", root.0);
            Ok(())
        }
        SignCmd::Draft { log, out, kind } => {
            let (_, root, v) = view(&log)?;
            let body = draft_body(&v, &root, kind)?;
            admit(&v, &body)?;
            let e = draft::next(&v, body, now_ms()).map_err(err)?;
            write_draft(&out, &e)?;
            println!(
                "drafted seq {}; collect signatures with `caphub sign add`",
                e.seq
            );
            println!("signing bytes SHA-256: {}", draft::summary(&e).1 .0);
            finish(partial_off(&v, &e.body))
        }
        SignCmd::Add {
            draft: d,
            log,
            key,
            expect_signing_sha256,
            box_config,
        } => {
            let mut e = draft::read(&d).map_err(err)?;
            let mut partial = None;
            let members: Vec<KeySetMember> = match (&log.store, &log.trust_root, e.seq) {
                // Entry 1 carries its own key set; it is never signed for a bucket that already
                // holds a log (a second entry 1 is equivocation material).
                (Some(store), None, 1) => {
                    if box_config.is_some() {
                        return Err(refused(
                            "--box-config is only for a box Release, not entry 1",
                        ));
                    }
                    // Any root reads the listing; only "is the bucket empty" matters here.
                    let store = open_store(store, &log.s3)?;
                    let v = LogView::read(&store.as_ref(), &Hash32("0".repeat(64))).map_err(err)?;
                    if v.has_objects() {
                        return Err(refused("the log bucket already holds objects: an entry 1 is never signed for it"));
                    }
                    genesis::members(&e).map_err(refused)?.to_vec()
                }
                (_, _, 1) => {
                    return Err(err(
                        "entry 1: give --store (the empty log bucket) and no --trust-root",
                    ))
                }
                (Some(store), Some(tr), _) => {
                    let (_, _, v) = view(&LogArgs {
                        store: store.clone(),
                        trust_root: tr.clone(),
                        s3: log.s3.clone(),
                    })?;
                    // Bind the draft to the log as read now: a stale or foreign draft would make
                    // a signed fork (equivocation).
                    if !v.is_next(&e).map_err(err)? {
                        return Err(refused(format!(
                            "this draft (seq {}) is not the next entry of this log: draft it again or rebase it",
                            e.seq
                        )));
                    }
                    admit(&v, &e.body)?;
                    partial = partial_off(&v, &e.body);
                    box_config_gate(&e.body, tr, box_config.as_deref())?;
                    v.key_set().map_err(err)?.1.to_vec()
                }
                _ => {
                    return Err(err(
                        "--store and --trust-root are needed for the key set in force",
                    ))
                }
            };
            draft::verify_existing(&e, &members).map_err(refused)?;
            let (json, hash) = draft::summary(&e);
            eprintln!(
                "You are signing:\n{}\nsigning bytes SHA-256: {}",
                clean(&json),
                hash.0
            );
            if expect_signing_sha256.trim() != hash.0 {
                return Err(refused(format!(
                    "--expect-signing-sha256 does not match this draft ({}); do not sign it",
                    hash.0
                )));
            }
            let signer = signer(&key, &members)?;
            draft::add_signature(&mut e, signer.as_ref(), &members).map_err(refused)?;
            draft::write(&d, &e).map_err(err)?;
            println!(
                "{} signed seq {}; {} signature(s)",
                clean(&signer.id()),
                e.seq,
                e.signatures.len()
            );
            finish(partial)
        }
        SignCmd::Check {
            draft: d,
            log,
            box_config,
        } => {
            let e = draft::read(&d).map_err(err)?;
            let (_, _, v) = view(&log)?;
            box_config_gate(&e.body, &log.trust_root, box_config.as_deref())?;
            let bytes = draft::bytes(&e).map_err(err)?;
            if e.seq == 1 {
                genesis::check(&e).map_err(refused)?;
            } else {
                admit(&v, &e.body)?;
                let applied = v
                    .dry_run(&bytes, now_ms() - crate::log::CLOCK_MARGIN_MS)
                    .map_err(|a| refused(genesis::describe(&a)))?;
                if let Some(w) = crate::log::no_effect_warning(&applied) {
                    eprintln!("WARNING: {w}");
                    println!(
                        "seq {} would be applied by every reader, but takes no effect",
                        e.seq
                    );
                    return Ok(());
                }
                if let Some(line) = partial_off(&v, &e.body) {
                    println!(
                        "seq {} would be applied by the readers that cannot read that entry either",
                        e.seq
                    );
                    return finish(Some(line));
                }
            }
            println!("seq {} would be applied by every reader", e.seq);
            Ok(())
        }
        SignCmd::Publish {
            draft: d,
            log,
            resign_out,
        } => {
            let e = draft::read(&d).map_err(err)?;
            let root = root_of(&log.trust_root)?;
            let store = open_store(&log.store, &log.s3)?;
            let mut partial = None;
            if e.seq != 1 {
                let v = LogView::read(&store.as_ref(), &root).map_err(err)?;
                admit(&v, &e.body)?;
                partial = partial_off(&v, &e.body);
            }
            match publish(&store.as_ref(), &root, &e) {
                Ok(Published::Landed {
                    key,
                    seq,
                    stored_hash,
                }) => {
                    println!("seq {seq} landed at {key} (stored hash {})", stored_hash.0);
                    // An unreadable entry may have landed just before it.
                    if partial.is_none() && matches!(e.body, EntryBody::OffSwitch { .. }) {
                        let v = LogView::read(&store.as_ref(), &root).map_err(err)?;
                        partial = partial_off(&v, &e.body);
                    }
                    finish(partial)
                }
                Ok(Published::ResignNeeded { draft: rebased }) => {
                    // An unsigned rebased draft: replacing an older one is harmless.
                    replace_unsigned_draft(&resign_out, &rebased)?;
                    println!("signing bytes SHA-256: {}", draft::summary(&rebased).1 .0);
                    Err((
                        EXIT_RESIGN,
                        format!(
                            "another valid entry landed first: re-sign {} (now seq {})",
                            resign_out.display(),
                            rebased.seq
                        ),
                    ))
                }
                // a signed entry refused as too early can still land later if nothing else
                // takes its seq. Signers who abandon it publish a following entry at once.
                Err(PublishError::Invalid(why)) if why.contains("14 days") => Err(refused(format!(
                    "readers would not apply this entry yet: {why}\nIf you ABANDON this signed entry, publish another entry now (any kind, e.g. `caphub sign draft … watcher-version`), so its seq {} is used and it can never land later. Otherwise keep it private and publish it once it is due.",
                    e.seq
                ))),
                Err(e @ (PublishError::Invalid(_) | PublishError::KeySetStale)) => Err(refused(e)),
                Err(e) => Err(err(e)),
            }
        }
        SignCmd::ArchiveAttestation {
            document,
            activation_seq,
            expect_tls_spki,
            expect_sha256,
            captured_at,
            captured_by,
            log,
            out,
            upload,
        } => {
            if out.is_none() && !upload {
                return Err(err("give --out and/or --upload"));
            }
            let hex64 = |s: &str, name: &str| {
                let h = Hash32(s.trim().to_string());
                if h.is_valid() {
                    Ok(h)
                } else {
                    Err(err(format!("{name} must be 64 lowercase hex characters")))
                }
            };
            let spki = expect_tls_spki
                .as_deref()
                .map(|s| hex64(s, "--expect-tls-spki"))
                .transpose()?;
            let want = expect_sha256
                .as_deref()
                .map(|s| hex64(s, "--expect-sha256"))
                .transpose()?;
            let doc = read_file(&document)?;
            let (store, _, v) = view(&log)?;
            if !v.alarms().is_empty() {
                return Err(refused(
                    "the release log raised alarms: nothing is archived against it",
                ));
            }
            let report = v.report().map_err(err)?;
            if report.alarms_total > 0 || report.equivocations_total > 0 {
                return Err(refused(
                    "the release log raised alarms: nothing is archived against it",
                ));
            }
            let roots = vec![caphub_verify::attestation::aws_nitro_root_der().map_err(err)?];
            let a = crate::archive::archive(
                &doc,
                activation_seq,
                &report,
                &roots,
                spki.as_ref(),
                captured_at.unwrap_or_else(now_ms),
                &captured_by,
            )
            .map_err(refused)?;
            let sha = Hash32::of(&a.bytes);
            if want.as_ref().is_some_and(|w| *w != sha) {
                return Err(refused(format!(
                    "the file's SHA-256 is {}, not the expected one",
                    sha.0
                )));
            }
            println!("key {}", a.key);
            println!("pcr0 {}", a.pcr0);
            println!("tls_spki {}", a.tls_spki.0);
            println!("sha256 {}", sha.0);
            if let Some(o) = &out {
                write_new(o, &a.bytes)?;
                println!("wrote {}", o.display());
            }
            if upload {
                upload_archive(&store.as_ref(), &log.store, &a)?;
            }
            Ok(())
        }
        SignCmd::Pin(PinCmd::RootKey {
            env,
            public_key,
            kms_key_arn,
            expect_root_key_id,
            previous,
            from_epoch,
            out,
        }) => {
            let env = Env::parse(&env).map_err(err)?;
            let pk = std::fs::read(&public_key)
                .map_err(|e| err(format!("{}: {e}", public_key.display())))?;
            let pin = match (previous, from_epoch) {
                (Some(p), Some(n)) => {
                    let prev = read_json(&p)?;
                    pins::root_key_rotate(env, &prev, n, &pk, &kms_key_arn).map_err(refused)?
                }
                _ => pins::root_key_pin(env, &pk, &kms_key_arn).map_err(refused)?,
            };
            let new = pin.keys.last().expect("a pin has a key");
            if new.root_key_id.0 != expect_root_key_id.trim() {
                return Err(refused(format!(
                    "this key's root_key_id is {}, not the expected one; nothing written",
                    new.root_key_id.0
                )));
            }
            pin_name(&out, &env.root_key_file())?;
            write_new(&out, &pins::file_bytes(&pin))?;
            if pin.keys.len() == 1 {
                // Unchanged output for a first pin (byte-identical to the installed a053049).
                println!("root_key_id {}", pin.keys[0].root_key_id.0);
            } else {
                for k in &pin.keys {
                    println!(
                        "root_key_id {} from epoch {}",
                        k.root_key_id.0, k.from_epoch
                    );
                }
            }
            Ok(())
        }
        SignCmd::Pin(PinCmd::Anchor {
            env,
            contract,
            previous,
            from_epoch,
            out,
        }) => {
            let env = Env::parse(&env).map_err(err)?;
            let pin = match (previous, from_epoch) {
                (Some(p), Some(n)) => {
                    let prev = read_json(&p)?;
                    pins::anchor_rotate(env, &prev, n, &contract).map_err(refused)?
                }
                _ => pins::anchor_pin(env, &contract).map_err(refused)?,
            };
            pin_name(&out, &env.anchor_file())?;
            write_new(&out, &pins::file_bytes(&pin))?;
            for d in &pin.deployments {
                println!(
                    "chain {} contract {} from epoch {}",
                    d.chain_id, d.contract, d.from_epoch
                );
            }
            Ok(())
        }
        SignCmd::Pin(PinCmd::BoxConfig {
            log,
            trust_root,
            draft,
            previous,
            out,
        }) => {
            let log = log_name(&log);
            let root = root_of(&trust_root)?;
            let prev = previous.as_deref().map(read_file).transpose()?;
            let bytes = relfiles::write_box_config(&read_file(&draft)?, log, prev.as_deref())
                .map_err(refused)?;
            kinds::box_config_check(&root, &bytes).map_err(refused)?;
            pin_name(&out, &format!("box-config.{}.json", log.as_str()))?;
            write_new(&out, &bytes)?;
            println!("box_config_sha256 {}", Hash32::of(&bytes).0);
            Ok(())
        }
        SignCmd::Pin(PinCmd::HistoricCerts {
            log,
            previous,
            certs,
            cert_sha256,
            out,
        }) => {
            let log = log_name(&log);
            let prev = previous.as_deref().map(read_file).transpose()?;
            let mut add = Vec::new();
            for c in &certs {
                add.push(
                    relfiles::cert_sha256(&read_file(c)?)
                        .map_err(|e| refused(format!("{}: {e}", c.display())))?,
                );
            }
            add.extend(cert_sha256.into_iter().map(Hash32));
            let bytes =
                relfiles::write_historic_certs(log, prev.as_deref(), &add).map_err(refused)?;
            pin_name(&out, &format!("historic-certs.{}.json", log.as_str()))?;
            write_new(&out, &bytes)?;
            for h in &add {
                println!("listed {}", h.0);
            }
            Ok(())
        }
    }
}

pub(crate) fn signer(k: &KeyArgs, members: &[KeySetMember]) -> Res<Box<dyn Signer>> {
    match (&k.key, &k.external) {
        (Some(p), None) => {
            let key = SoftwareKey::load(p).map_err(err)?;
            let Some(id) = &k.as_id else {
                return Ok(Box::new(key));
            };
            // Only a member that lists THIS public key: never a way to sign as someone else.
            let holds = members.iter().any(|m| {
                m.id == *id
                    && m.alg == key.alg()
                    && m.public_key.decode().ok().as_deref() == Some(key.public_key())
            });
            if !holds {
                return Err(refused(format!(
                    "--as {}: no member of the key set has that id with this key",
                    clean(id)
                )));
            }
            Ok(Box::new(key.signing_as(id)))
        }
        (None, Some(program)) => {
            let id = k.id.clone().unwrap_or_default();
            let m = members
                .iter()
                .find(|m| m.id == id)
                .ok_or_else(|| refused(format!("{id} is not a member of the key set")))?;
            Ok(Box::new(ExternalSigner {
                id,
                alg: m.alg,
                public_key: m
                    .public_key
                    .decode()
                    .map_err(|_| refused("member key is not base64url"))?,
                program: program.clone(),
                args: k.external_args.clone(),
                timeout: std::time::Duration::from_secs(k.external_timeout_secs),
            }))
        }
        _ => Err(err("give --key FILE or --external PROGRAM --id ID")),
    }
}

fn draft_body(v: &LogView, root: &Hash32, kind: DraftKind) -> Res<EntryBody> {
    let k = |r: Result<EntryBody, kinds::KindError>| r.map_err(refused);
    match kind {
        DraftKind::Release {
            component,
            version,
            source_sha256,
            manifests,
            enclave_image,
            build_record,
            log_name,
            box_config,
            previous_manifest,
            box_main,
        } => {
            // deny_unknown_fields (pb-formats): only the three BoxMain fields.
            let box_main: Option<pb_formats::releaselog::BoxMain> =
                box_main.as_deref().map(read_json).transpose()?;
            let ms: Vec<BuildManifest> =
                manifests.iter().map(|p| read_json(p)).collect::<Res<_>>()?;
            let log = self::log_name(&log_name);
            let cfg = read_file(&box_config)?;
            let prev: Option<BuildManifest> =
                previous_manifest.as_deref().map(read_json).transpose()?;
            let previous_mode_a =
                kinds::previous_mode_a_list(v, &component, prev.as_ref()).map_err(refused)?;
            k(kinds::release(&ReleaseInput {
                box_config: &cfg,
                previous_mode_a,
                component: &component,
                version: &version,
                source_sha256: Hash32(source_sha256),
                manifests: &ms,
                enclave_image: enclave_image.as_deref(),
                build_record,
                log,
                trust_root: root,
                box_main,
            }))
        }
        DraftKind::RunStaging { release_seq } => {
            k(kinds::release_ref(v, RefKind::RunStaging, release_seq))
        }
        DraftKind::RunProduction { release_seq } => {
            k(kinds::release_ref(v, RefKind::RunProduction, release_seq))
        }
        DraftKind::WatcherVersion { release_seq } => {
            k(kinds::release_ref(v, RefKind::WatcherVersion, release_seq))
        }
        DraftKind::StagingPassed {
            release_seq,
            report,
        } => {
            let r =
                std::fs::read(&report).map_err(|e| err(format!("{}: {e}", report.display())))?;
            k(kinds::staging_passed_body(v, release_seq, &r))
        }
        DraftKind::Activate {
            release_seq,
            fast_lane,
            reason,
        } => k(kinds::activation(v, release_seq, fast_lane, reason)),
        DraftKind::Off { scope, reason_code } => k(kinds::off_switch(
            kinds::parse_scope(&scope).map_err(refused)?,
            &reason_code,
        )),
        DraftKind::On { scope } => Ok(kinds::on_switch(
            kinds::parse_scope(&scope).map_err(refused)?,
        )),
        DraftKind::Keyset { members } => {
            let ms: Vec<KeySetMember> = read_json(&members)?;
            let (body, change) = kinds::key_set(v, ms).map_err(refused)?;
            eprintln!(
                "signers: {}",
                match change {
                    kinds::KeySetChange::EngineersOnly => "2 of 3 engineers (engineer keys only)",
                    kinds::KeySetChange::Reset => "2 of 3 managers (key-set reset)",
                }
            );
            Ok(body)
        }
        DraftKind::ServerEnroll {
            server_id,
            ip,
            public_key,
        } => k(kinds::server_enroll(&server_id, &ip, &B64u(public_key))),
        DraftKind::ServerRevoke { server_id } => k(kinds::server_revoke(&server_id)),
        DraftKind::BreakGlass {
            server_id,
            minutes,
            reason,
        } => k(kinds::break_glass(&server_id, minutes, &reason)),
    }
}
