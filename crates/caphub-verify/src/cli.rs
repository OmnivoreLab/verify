//! Subcommand entry point wired into the `caphub` binary. `caphub-release` and `caphub-watch`
//! follow the same shape: a `clap::Subcommand` enum plus `run(cmd) -> ExitCode`.
//!
//! Exit codes: 0 = verified, 1 = refused (the check failed: stop), 2 = could not run the check,
//! 3 = verified but with a real alarm or a gap (release log: a signed fork or equivocation, delete
//! markers, extra versions, an allow-list that would go back), 4 = `verify
//! stream` only: everything checkable without the chain verified, 5 = `verify release` only: the
//! chain is valid and every alarm is a no-op object any uploader could write, 6 = this
//! caphub is too old: the log holds a genuine, validly signed entry it cannot read, so nothing after it
//! (an off switch included) is known. Never a pass.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Subcommand;
use pb_formats::common::Hash32;
use pb_releaselog::{self as releaselog, LogReport, ReplayError};

use crate::attestation::{self, Expect, PCR_LEN};
use crate::{live, source};

pub const EXIT_REFUSED: u8 = 1;
pub const EXIT_ERROR: u8 = 2;
pub const EXIT_ALARMS: u8 = 3;
/// `verify stream` only: everything checkable without the chain was verified; the on-chain anchor
/// (and what only it can establish) was not. Never a pass, but distinct from a real gap (3).
pub const EXIT_CHAIN_UNCHECKED: u8 = 4;
/// `verify release` only: the chain is valid and every alarm is a no-op object an uploader could
/// write within the bucket policy; distinct from a real problem (3).
pub const EXIT_NOOP_ALARMS: u8 = 5;
/// The release log holds a genuine entry (2 engineers or 2 managers signed it) that this caphub cannot
/// read: everything after it is unknown, so no check that needs the log has a result. Update caphub.
pub const EXIT_READER_TOO_OLD: u8 = 6;

#[derive(Debug, Subcommand)]
pub enum VerifyCmd {
    /// Check the public release log: unbroken numbering and hash chain, signatures and thresholds.
    /// Exit 0 clean, 5 only no-op alarms (junk objects), 3 a real alarm.
    Release {
        /// Local mirror of the release-log bucket (index.json + entries/).
        #[arg(long)]
        mirror: PathBuf,
        /// Pinned hash (64 hex) of entry 1, the first key set (release/trust-root.sha256).
        #[arg(long)]
        trust_root: String,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
        /// Also write pb-ledger's PCR0 allow-list here as canonical JSON, atomically.
        /// If the log cannot be verified, the existing file is left untouched.
        #[arg(long, requires = "box_config")]
        pcr0_allow_out: Option<PathBuf>,
        /// With --pcr0-allow-out: the activated box release's signed box config (its
        /// sha256 == its body.box_config_sha256). The list names its attestation root
        /// (attestation_root_sha256), which pb-ledger requires and checks against its own root.
        #[arg(long, requires = "pcr0_allow_out")]
        box_config: Option<PathBuf>,
    },
    /// Compare a reproducible build's manifest (ci-repro's build-<log>.json) with a release entry of
    /// the verified release log on every field it records. Builds nothing itself.
    Rebuild {
        /// Local mirror of the release-log bucket.
        #[arg(long)]
        mirror: PathBuf,
        /// Pinned hash (64 hex) of release-log entry 1.
        #[arg(long)]
        trust_root: String,
        /// Which log the release belongs to: prod or dev (never inferred).
        #[arg(long, value_parser = ["prod", "dev"])]
        log: String,
        /// The build manifest (build-<log>.json) of the build to compare.
        #[arg(long)]
        manifest: PathBuf,
        /// The release entry's seq; default: the release of the newest activation.
        #[arg(long)]
        release_seq: Option<u64>,
    },
    /// Live attestation of the box with our own nonce, against the activated release.
    Box {
        /// Keys host, e.g. keys.capcore.dev (SNI, Host header).
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 443)]
        port: u16,
        /// Dial this address instead of resolving the host (local stacks), e.g. 127.0.0.1:8443.
        #[arg(long)]
        connect_to: Option<String>,
        /// Local mirror of the release-log bucket, for the activated PCRs.
        #[arg(long)]
        mirror: PathBuf,
        /// Pinned hash (64 hex) of release-log entry 1.
        #[arg(long)]
        trust_root: String,
        /// the ACTIVATED box release's signed box config (its sha256 must be the
        /// release's box_config_sha256); the attestation root is the one it names. Without it, or
        /// when it names none, the built-in AWS Nitro root. A non-AWS root: dev-only log only.
        #[arg(long)]
        box_config: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        timeout_secs: u64,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check the box's signature on a stored identity, key or rule-book file, with
    /// record keys pinned only from stored attestations of activated box versions.
    File {
        #[arg(long, value_enum)]
        kind: FileKind,
        /// The stored file (JSON, as in S3; rule books decrypted).
        #[arg(long)]
        file: PathBuf,
        /// Stored AttestationResponse(s) to pin record keys from (repeatable).
        #[arg(long = "attestation", required = true)]
        attestations: Vec<PathBuf>,
        /// Local mirror of the release-log bucket (activated box versions).
        #[arg(long)]
        mirror: PathBuf,
        /// Pinned hash (64 hex) of release-log entry 1.
        #[arg(long)]
        trust_root: String,
        /// the ACTIVATED box release's signed box config (its sha256 must be the
        /// release's box_config_sha256); the attestation root is the one it names. Without it, or
        /// when it names none, the built-in AWS Nitro root. A non-AWS root: dev-only log only.
        #[arg(long)]
        box_config: Option<PathBuf>,
        /// The file's S3 LastModified, Unix ms (it must precede the signing box
        /// version's off switch).
        #[arg(long)]
        stored_at: i64,
    },
    /// Check public certificate logs: every certificate for a keys host must carry an attested
    /// box TLS key (one per allowed box version); any other is an alarm (exit 1).
    Cert {
        /// Keys host names to look up (repeatable), e.g. keys.capcore.dev.
        #[arg(long = "host", required = true)]
        hosts: Vec<String>,
        /// Stored AttestationResponse(s) of allowed box versions (repeatable). Optional: archived
        /// attestations in <mirror>/attestations/<pcr0>.json are read and re-verified as well.
        #[arg(long = "attestation")]
        attestations: Vec<PathBuf>,
        /// Local mirror of the release-log bucket (which box versions are allowed).
        #[arg(long)]
        mirror: PathBuf,
        /// Pinned hash (64 hex) of release-log entry 1.
        #[arg(long)]
        trust_root: String,
        /// the ACTIVATED box release's signed box config (its sha256 must be the
        /// release's box_config_sha256); the attestation root is the one it names. Without it, or
        /// when it names none, the built-in AWS Nitro root. A non-AWS root: dev-only log only.
        #[arg(long)]
        box_config: Option<PathBuf>,
        /// Logged certificates from a directory of .der/.crt/.pem files (offline).
        #[arg(long, conflicts_with = "ct_endpoint")]
        ct_dir: Option<PathBuf>,
        /// crt.sh-style endpoint to query (only the host names are sent), e.g. https://crt.sh
        #[arg(long)]
        ct_endpoint: Option<String>,
        /// Cert Spotter API to query as well (only the host names are sent), e.g.
        /// https://api.certspotter.com. With --ct-endpoint, either source answering is enough.
        #[arg(long, conflicts_with = "ct_dir")]
        certspotter: Option<String>,
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
    },
    /// Verify a downloaded ledger stream: record chain, tag-key commitments, box
    /// records (envelope; signature and PCR0 with --attestation), epoch roots signed by the
    /// built-in ledger root key, inclusion in each epoch's leaf set, the anchor-hash chain.
    /// Never exits 0 until the on-chain anchor is read: exit 4 = everything checkable offline
    /// verified, only the chain-dependent checks remain; exit 3 = something else not checked.
    #[command(group(clap::ArgGroup::new("root_key").required(true).args(["env", "root_key_pin_file"])))]
    Stream {
        /// Downloaded stream: tag-key.json, pages/*.json, roots/<n>.root.json, leafsets/<n>.lset.
        /// Download roots and leaf sets first, then pages, so a record sealed in between is not
        /// mistaken for a withheld one.
        #[arg(long)]
        dir: PathBuf,
        /// The stream you expect (e.g. tenant:<64 hex>); a download of any other stream is refused.
        #[arg(long)]
        stream: String,
        /// Which built-in ledger root key to trust.
        #[arg(long, value_enum)]
        env: Option<crate::ledger::pins::LedgerEnv>,
        /// Read the ledger root-key pin from this file instead of the built-in one;
        /// always reported as not checked.
        #[arg(long)]
        root_key_pin_file: Option<PathBuf>,
        /// Stored AttestationResponse(s) to pin box record keys from (repeatable), for the box
        /// signature and PCR0 of box records (d); needs --mirror and --trust-root.
        #[arg(long = "attestation", requires_all = ["mirror", "trust_root"])]
        attestations: Vec<PathBuf>,
        /// Local mirror of the release-log bucket (activated box versions).
        #[arg(long)]
        mirror: Option<PathBuf>,
        /// Pinned hash (64 hex) of release-log entry 1.
        #[arg(long)]
        trust_root: Option<String>,
        /// the ACTIVATED box release's signed box config (its sha256 must be the
        /// release's box_config_sha256); the attestation root is the one it names. Without it, or
        /// when it names none, the built-in AWS Nitro root. A non-AWS root: dev-only log only.
        #[arg(long)]
        box_config: Option<PathBuf>,
        /// Verify with pb-ledger's older formulas and this leaf domain (migration only).
        #[arg(long)]
        legacy_leaf_domain: Option<String>,
    },
}

/// `caphub verify`: with no subcommand, the full check anyone can run (release log, live box,
/// certificate logs) against a public log built into this caphub.
#[derive(Debug, clap::Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct VerifyArgs {
    #[command(subcommand)]
    pub cmd: Option<VerifyCmd>,
    #[command(flatten)]
    pub plain: PlainOpts,
}

/// Options of plain `caphub verify`.
#[derive(Debug, clap::Args)]
pub struct PlainOpts {
    /// Which public release log: its trust root and bucket are built in.
    #[arg(long, value_enum, default_value = "dev")]
    pub log: crate::publog::Log,
    /// Use this local mirror (index.json + entries/) instead of fetching the log.
    #[arg(long)]
    pub mirror: Option<PathBuf>,
    /// Where the fetched log is kept (default ~/.cache/caphub/releaselog-<log>).
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,
    /// The keys host whose live box is checked.
    #[arg(long, default_value = "keys.capcore.dev")]
    pub host: String,
    /// crt.sh-style certificate log search (only the host name is sent).
    #[arg(long, default_value = "https://crt.sh")]
    pub ct_endpoint: String,
    /// Second certificate log search (Cert Spotter); the check counts if either source answers.
    #[arg(long, default_value = crate::ct::CERTSPOTTER)]
    pub certspotter: String,
    #[arg(long, default_value_t = 30)]
    pub timeout_secs: u64,
}

pub fn run_args(a: VerifyArgs) -> ExitCode {
    match a.cmd {
        Some(c) => run(c),
        None => plain(a.plain),
    }
}

/// The number behind an exit code this tool returns (ExitCode has no getter).
fn code_of(c: ExitCode) -> u8 {
    [
        0,
        EXIT_REFUSED,
        EXIT_ERROR,
        EXIT_ALARMS,
        EXIT_NOOP_ALARMS,
        EXIT_READER_TOO_OLD,
    ]
    .into_iter()
    .find(|n| c == ExitCode::from(*n))
    .unwrap_or(EXIT_ERROR)
}

fn step_text(code: u8) -> &'static str {
    match code {
        0 => "OK",
        EXIT_NOOP_ALARMS => "OK, with no-op alarms (junk objects; see above)",
        EXIT_ALARMS => "ALARM (see above)",
        EXIT_REFUSED => "REFUSED (see above)",
        EXIT_READER_TOO_OLD => "this caphub is too old to read it (see above)",
        _ => "could not run (see above)",
    }
}

/// Plain `caphub verify`: release log, then the live box, then the certificate logs; one summary.
/// The exit code is the worst step's: refused 1, too old 6, alarm 3, could not run 2, no-op alarms 5, else 0.
fn plain(o: PlainOpts) -> ExitCode {
    use crate::publog;
    let log = o.log;
    let Some(trust_root) = log.trust_root() else {
        eprintln!("no {} release log is built into this caphub", log.name());
        return ExitCode::from(EXIT_ERROR);
    };
    if !valid_host(&o.host) {
        eprintln!("--host {} is not a host name", clean(&o.host));
        return ExitCode::from(EXIT_ERROR);
    }
    let mut fetched: Option<u64> = None;
    let cache = o
        .cache_dir
        .clone()
        .or_else(|| publog::default_cache_dir(log));
    let mirror = match (&o.mirror, &cache, log.bucket_url()) {
        (Some(m), _, _) => m.clone(),
        (None, Some(dir), Some(url)) => {
            eprintln!(
                "fetching the public {} release log into {}",
                log.name(),
                clean(dir.display())
            );
            match publog::sync(url, dir, Duration::from_secs(o.timeout_secs)) {
                Ok(n) => {
                    eprintln!("{n} entries fetched");
                    fetched = Some(n);
                    dir.clone()
                }
                Err(publog::SyncError::Regressed(e)) => {
                    eprintln!(
                        "REFUSED: the public {} release log: {}",
                        log.name(),
                        clean(e)
                    );
                    println!("release log ({}): REFUSED (shorter than, or different from, the last fetch)", log.name());
                    println!("RESULT: REFUSED (exit {EXIT_REFUSED})");
                    return ExitCode::from(EXIT_REFUSED);
                }
                Err(e) => {
                    eprintln!("cannot fetch the {} release log: {}", log.name(), clean(e));
                    println!("release log ({}): could not be fetched", log.name());
                    println!("RESULT: could not run (exit {EXIT_ERROR})");
                    return ExitCode::from(EXIT_ERROR);
                }
            }
        }
        (None, None, _) => {
            eprintln!("no cache directory: give --cache-dir (or set $HOME), or --mirror");
            return ExitCode::from(EXIT_ERROR);
        }
        (None, _, None) => {
            eprintln!("the {} release log has no public bucket", log.name());
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let mut lines = Vec::new();
    let mut codes = Vec::new();
    let rel = code_of(release(&mirror, trust_root, false, None, None));
    codes.push(rel);
    let rep = load_log(&mirror, trust_root).ok();
    // Archived attestations of every activated version, for the certificate step (fetched only
    // when this run fetched the log; with --mirror they are read from <mirror>/attestations/).
    if let (None, Some(url), Some(rep)) = (&o.mirror, log.bucket_url(), &rep) {
        let pcr0s: Vec<String> = rep.activations.iter().map(|a| a.pcr0.clone()).collect();
        for n in
            publog::fetch_attestations(url, &mirror, &pcr0s, Duration::from_secs(o.timeout_secs))
        {
            eprintln!("archived attestation not fetched: {}", clean(n));
        }
    }
    let newest = rep.as_ref().and_then(|rep| {
        let allow = rep.pcr0_allow_list();
        rep.activations
            .iter()
            .filter(|a| allow.entries.iter().any(|e| e.activation_seq == a.seq))
            .max_by_key(|a| a.seq)
            .map(|a| (a.release_seq, a.pcr0.clone()))
    });
    lines.push(match (&newest, rel) {
        (Some((r, p)), 0 | EXIT_NOOP_ALARMS | EXIT_ALARMS) => format!(
            "release log ({}{}): {}; newest activated release {r} (pcr0 {p})",
            log.name(),
            fetched
                .map(|n| format!(", {n} entries fetched"))
                .unwrap_or_default(),
            step_text(rel)
        ),
        _ => format!("release log ({}): {}", log.name(), step_text(rel)),
    });
    if matches!(rel, EXIT_REFUSED | EXIT_ERROR | EXIT_READER_TOO_OLD) {
        lines.push(format!("box {}: not checked (needs a valid log)", o.host));
        lines.push("certificates: not checked (needs a valid log)".into());
    } else {
        let att = cache.as_ref().map(|d| d.join("live-attestation.json"));
        let bx = code_of(verify_box(
            &o.host,
            443,
            None,
            &mirror,
            trust_root,
            // plain verify takes no box config, so the built-in AWS Nitro root.
            None,
            o.timeout_secs,
            false,
            att.as_deref(),
        ));
        codes.push(bx);
        lines.push(format!("box {}: {}", o.host, step_text(bx)));
        match (bx, att) {
            (0, Some(att)) => {
                let ct = code_of(verify_cert(
                    std::slice::from_ref(&o.host),
                    std::slice::from_ref(&att),
                    &mirror,
                    trust_root,
                    None,
                    None,
                    Some(&o.ct_endpoint),
                    Some(&o.certspotter),
                    o.timeout_secs,
                ));
                codes.push(ct);
                lines.push(format!("certificates ({}): {}", o.host, step_text(ct)));
            }
            (0, None) => {
                // The box passed but its attestation could not be handed on: not a pass.
                codes.push(EXIT_ERROR);
                lines.push(
                    "certificates: could not run (no cache directory for the attestation; give --cache-dir)".into(),
                );
            }
            _ => lines.push("certificates: not checked (needs a verified box)".into()),
        }
    }
    let worst = [
        EXIT_REFUSED,
        EXIT_READER_TOO_OLD,
        EXIT_ALARMS,
        EXIT_ERROR,
        EXIT_NOOP_ALARMS,
    ]
    .into_iter()
    .find(|c| codes.contains(c))
    .unwrap_or(0);
    println!();
    println!("caphub verify summary:");
    for l in &lines {
        println!("  {l}");
    }
    println!(
        "RESULT: {} (exit {worst})",
        match worst {
            0 => "OK",
            EXIT_NOOP_ALARMS => "OK with no-op alarms",
            EXIT_ALARMS => "ALARM",
            EXIT_REFUSED => "REFUSED",
            EXIT_READER_TOO_OLD => "CAPHUB TOO OLD",
            _ => "could not run",
        }
    );
    ExitCode::from(worst)
}

pub fn run(cmd: VerifyCmd) -> ExitCode {
    match cmd {
        VerifyCmd::Release {
            mirror,
            trust_root,
            json,
            pcr0_allow_out,
            box_config,
        } => release(
            &mirror,
            &trust_root,
            json,
            pcr0_allow_out.as_deref(),
            box_config.as_deref(),
        ),
        VerifyCmd::Box {
            host,
            port,
            connect_to,
            mirror,
            trust_root,
            box_config,
            timeout_secs,
            json,
        } => verify_box(
            &host,
            port,
            connect_to.as_deref(),
            &mirror,
            &trust_root,
            box_config.as_deref(),
            timeout_secs,
            json,
            None,
        ),
        VerifyCmd::File {
            kind,
            file,
            attestations,
            mirror,
            trust_root,
            box_config,
            stored_at,
        } => verify_file(
            kind,
            &file,
            &attestations,
            &mirror,
            &trust_root,
            box_config.as_deref(),
            stored_at,
        ),
        VerifyCmd::Cert {
            hosts,
            attestations,
            mirror,
            trust_root,
            box_config,
            ct_dir,
            ct_endpoint,
            certspotter,
            timeout_secs,
        } => verify_cert(
            &hosts,
            &attestations,
            &mirror,
            &trust_root,
            box_config.as_deref(),
            ct_dir.as_deref(),
            ct_endpoint.as_deref(),
            certspotter.as_deref(),
            timeout_secs,
        ),
        VerifyCmd::Stream {
            dir,
            stream,
            env,
            root_key_pin_file,
            attestations,
            mirror,
            trust_root,
            box_config,
            legacy_leaf_domain,
        } => verify_stream_cmd(&StreamOpts {
            dir,
            stream,
            env,
            root_key_pin_file,
            attestations,
            mirror,
            trust_root,
            box_config,
            legacy_leaf_domain,
        }),
        VerifyCmd::Rebuild {
            mirror,
            trust_root,
            log,
            manifest,
            release_seq,
        } => verify_rebuild(&mirror, &trust_root, &log, &manifest, release_seq),
    }
}

/// Reads and verifies the release log. Err carries the exit code to return.
pub fn load_log(mirror: &Path, trust_root: &str) -> Result<LogReport, ExitCode> {
    load_log_entries(mirror, trust_root).map(|(rep, _)| rep)
}

/// As [`load_log`], with the stored entries the report was made from.
pub fn load_log_entries(
    mirror: &Path,
    trust_root: &str,
) -> Result<(LogReport, Vec<releaselog::StoredEntry>), ExitCode> {
    let root = Hash32(trust_root.trim().to_ascii_lowercase());
    if !root.is_valid() {
        eprintln!("--trust-root must be 64 hex characters");
        return Err(ExitCode::from(EXIT_ERROR));
    }
    let entries = source::read_mirror(mirror).map_err(|e| {
        eprintln!("cannot read release log: {}", clean(&e));
        ExitCode::from(EXIT_ERROR)
    })?;
    let rep = releaselog::verify_log(&entries, &root).map_err(|r| match r {
        ReplayError::Paused(p @ releaselog::Pause::ReaderTooOld { .. }) => {
            eprintln!("STOP: release log: {}", clean(&p));
            eprintln!("Nothing after that entry is known (an off switch could follow). Update caphub.");
            ExitCode::from(EXIT_READER_TOO_OLD)
        }
        // A pause is a read problem (retry), not a verdict about the log.
        ReplayError::Paused(p) => {
            eprintln!("cannot finish reading the release log: {}", clean(&p));
            ExitCode::from(EXIT_ERROR)
        }
        ReplayError::NoGenesis { alarms } => {
            for a in alarms.iter().take(20) {
                eprintln!("ALARM: {}", clean(a));
            }
            eprintln!("REFUSED: release log: entry 1 (the pinned trust root) is missing or invalid; nothing is trusted");
            ExitCode::from(EXIT_REFUSED)
        }
    })?;
    Ok((rep, entries))
}

/// An exchange's name as the release log writes it.
pub fn exchange_name(e: pb_formats::common::Exchange) -> String {
    serde_json::to_string(&e)
        .expect("an exchange serializes")
        .trim_matches('"')
        .to_string()
}

/// The last line of `verify release`, for tools that act on the log without a person. Nothing can be deleted from a
/// log, so junk keeps the exit code and the alarms for good; it does not make the log unusable. Anything that may
/// hide a valid entry does. No such line, or more than one, means NO.
fn usable_line(rep: &LogReport, went_back: bool) -> String {
    let no = if went_back {
        Some("it is older than one seen before")
    } else if !rep.beyond_end.is_empty() {
        Some("an entry is missing before the last one")
    } else if rep.equivocations_total > 0 {
        Some("two valid entries for one place")
    } else if !rep.fresh {
        Some("a signed entry cannot be read and is not settled")
    } else {
        None
    };
    match no {
        Some(why) => format!("usable: NO, {why}"),
        None => format!(
            "usable: yes, log {}, settled at seq {}",
            rep.log_id.0, rep.head_seq
        ),
    }
}

/// One line per activated integration that counts for some fund, the newest of each exchange last.
fn integration_lines(rep: &LogReport) -> Vec<String> {
    rep.integrations
        .iter()
        .flat_map(|(exchange, all)| all.iter().map(move |i| (exchange, i)))
        .map(|(exchange, i)| {
            let hosts: Vec<&str> = i.integration.hosts.iter().map(|h| h.api.as_str()).collect();
            format!(
                "integration {}: entry {}, activated at seq {}{}, hosts {}",
                exchange_name(*exchange),
                i.integration_seq,
                i.seq,
                if i.fast_lane { " (fast lane)" } else { "" },
                hosts.join(", ")
            )
        })
        .collect()
}

/// How serious a release log's alarms are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum AlarmLevel {
    None,
    /// Only no-op objects any uploader could write within the bucket policy: invalid or unsigned
    /// entries, keys beyond the end, ignored names.
    NoOpOnly,
    /// Anything else: a signed fork or equivocation, delete markers or extra versions (the policy
    /// forbids both), or alarms no longer in the report to classify.
    Real,
}

/// Prints the report's alarms (never raw attacker text) and classifies them.
fn print_alarms(rep: &LogReport) -> AlarmLevel {
    use releaselog::AlarmKind;
    if rep.equivocations_total > 0 {
        eprintln!(
            "HIGH SEVERITY: {} equivocation(s): validly signed conflicting entries; investigate",
            rep.equivocations_total
        );
        if let Some(first) = &rep.first_equivocation {
            eprintln!("HIGH SEVERITY: the first: {}", clean(first));
        }
    }
    for (key, n) in &rep.single_signer_forks {
        eprintln!(
            "ALARM: {n} fork(s) signed by one key only (key {}): no-ops; check that key",
            clean(key)
        );
    }
    for a in &rep.alarms {
        match &a.stored_hash {
            Some(h) => eprintln!("ALARM: {} (stored sha256 {})", clean(a), clean(&h.0)),
            None => eprintln!("ALARM: {}", clean(a)),
        }
    }
    // Repeat single-signer forks are counted, not kept (grouped per key): they are not "hidden".
    let grouped: u64 = rep.single_signer_forks.values().map(|n| n - 1).sum();
    let hidden = rep
        .alarms_total
        .saturating_sub(rep.alarms.len() as u64)
        .saturating_sub(grouped);
    if hidden > 0 {
        eprintln!("ALARM: {hidden} earlier alarms not shown");
    }
    for (what, keys) in [
        ("stray key under entries/", &rep.stray_keys),
        ("key after the end of the log", &rep.beyond_end),
    ] {
        for k in keys.iter().take(50) {
            eprintln!("ALARM: {what}: {}", clean(k));
        }
        if keys.len() > 50 {
            eprintln!("ALARM: {} more ({what})", keys.len() - 50);
        }
    }
    let any = rep.alarms_total > 0 || !rep.stray_keys.is_empty() || !rep.beyond_end.is_empty();
    // a signed entry refused on content is the signers' own act the first time its
    // signing input is seen (real, counted even if evicted); later copies are replays (no-op).
    let real = rep.equivocations_total > 0
        || !rep.single_signer_forks.is_empty()
        || rep.signed_refused_first > 0
        || hidden > 0
        || rep.alarms.iter().any(|a| {
            !matches!(
                a.kind,
                AlarmKind::Ignored { .. } | AlarmKind::SignedRefused { first: false, .. }
            )
        });
    match (any, real) {
        (false, _) => AlarmLevel::None,
        (true, false) => AlarmLevel::NoOpOnly,
        (true, true) => AlarmLevel::Real,
    }
}

/// Writes `bytes` to `path` atomically: a temp file in the same directory, flushed to disk, then
/// renamed over the target (readers see the old list or the new one, never a mix).
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("no file name"))?;
    // Unpredictable temp name, created with O_CREAT|O_EXCL (create_new: an existing path, symlink
    // included, is refused and never followed), mode 0644. The
    // output directory must be writable only by the job's user (the rename target is replaced).
    let mut rnd = [0u8; 16];
    aws_lc_rs::rand::fill(&mut rnd).map_err(|_| std::io::Error::other("no randomness"))?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        name.to_string_lossy(),
        hex::encode(rnd)
    ));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)?;
    let r = f
        .write_all(bytes)
        .and_then(|_| f.sync_all())
        .and_then(|_| std::fs::rename(&tmp, path))
        // Make the rename itself durable.
        .and_then(|_| std::fs::File::open(dir)?.sync_all());
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

fn release(
    mirror: &Path,
    trust_root: &str,
    json: bool,
    pcr0_allow_out: Option<&Path>,
    box_config: Option<&Path>,
) -> ExitCode {
    // On any verification failure we return before touching the allow-list file.
    // Exit 3 whatever the alarms: the list would have gone back, or the old one was unreadable.
    let mut went_back = false;
    let rep = match load_log(mirror, trust_root) {
        Ok(r) => r,
        Err(c) => return c,
    };
    if let Some(out) = pcr0_allow_out {
        // the root the ledger enforces comes only from the activated release's signed
        // box config (clap requires --box-config here; a list without the root is invalid).
        if box_config.is_none() {
            eprintln!("REFUSED: --pcr0-allow-out needs --box-config (the list names the attestation root)");
            return ExitCode::from(EXIT_REFUSED);
        }
        let root = match attestation_root(&rep, trust_root, box_config) {
            Ok((r, _)) => r,
            Err(e) => return att_root_exit(e),
        };
        let list = rep.pcr0_allow_list_v2(root.sha256.clone());
        // Never a panic: canonical_bytes refuses integers beyond ±(2^53−1).
        let bytes = match pb_formats::canonical::canonical_bytes(&list) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("cannot encode the pcr0 allow-list: {}", clean(&e));
                return ExitCode::from(EXIT_ERROR);
            }
        };
        // never go backwards. An existing list of the same log at a higher log_seq means
        // this mirror is behind (or rolled back): alarm, leave the file as it is.
        // Read only a regular file (not through a symlink), at most 1 MiB.
        // Either version counts: a v1 list written before the root was bound is checked too.
        let existing: Option<(Hash32, u64)> = std::fs::symlink_metadata(out)
            .ok()
            .filter(|m| m.file_type().is_file() && m.len() <= 1 << 20)
            .and_then(|_| {
                use std::io::Read;
                let mut b = Vec::new();
                std::fs::File::open(out)
                    .and_then(|f| f.take((1 << 20) + 1).read_to_end(&mut b))
                    .ok()?;
                if let Ok(l) = pb_formats::releaselog::parse_pcr0_allow_list_v2(&b) {
                    return Some((l.log_id, l.log_seq));
                }
                pb_formats::canonical::from_slice_checked::<pb_formats::releaselog::Pcr0AllowList>(
                    &b,
                )
                .ok()
                .filter(|l| l.v == 1)
                .map(|l| (l.log_id, l.log_seq))
            });
        // An existing file that is not a readable list (corrupt, a symlink, too big) cannot be
        // checked for going back: replaced, but never silently (exit 3).
        if existing.is_none() && std::fs::symlink_metadata(out).is_ok() {
            eprintln!(
                "ALARM: {} exists but is not a readable pcr0 allow-list; replaced without the go-back check",
                clean(out.display())
            );
            went_back = true;
        }
        match existing {
            Some((old_log, old_seq)) if old_log == list.log_id && old_seq > list.log_seq => {
                eprintln!(
                    "ALARM: the pcr0 allow-list would go back from log seq {} to {}; {} left unchanged",
                    old_seq,
                    list.log_seq,
                    clean(out.display())
                );
                went_back = true;
            }
            _ => {
                if let Err(e) = write_atomic(out, &bytes) {
                    eprintln!("cannot write {}: {}", clean(out.display()), clean(&e));
                    return ExitCode::from(EXIT_ERROR);
                }
                eprintln!(
                    "pcr0 allow-list: {} version(s) at log seq {} -> {}",
                    list.entries.len(),
                    list.log_seq,
                    clean(out.display())
                );
            }
        }
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&rep).expect("report serializes")
        );
    } else {
        println!(
            "release log OK: {} valid entries in {} keys, head {}, key set v{}",
            rep.head_seq, rep.keys_read, rep.head_hash.0, rep.key_set_version
        );
        match rep.activations.last() {
            Some(a) => println!(
                "activated: release {} pcr0 {}{}",
                a.release_seq,
                a.pcr0,
                if a.fast_lane { " (fast lane)" } else { "" }
            ),
            None => println!("activated: none"),
        }
        for l in integration_lines(&rep) {
            println!("{l}");
        }
        for s in &rep.switched_off {
            println!(
                "switched off: {}",
                serde_json::to_string(s).expect("scope serializes")
            );
        }
    }
    if !json {
        println!("{}", usable_line(&rep, went_back));
    }
    // 0 clean; 5 only no-op alarms (junk an uploader could write); 3 a real problem.
    match (print_alarms(&rep), went_back) {
        (_, true) | (AlarmLevel::Real, _) => ExitCode::from(EXIT_ALARMS),
        (AlarmLevel::NoOpOnly, false) => ExitCode::from(EXIT_NOOP_ALARMS),
        (AlarmLevel::None, false) => ExitCode::SUCCESS,
    }
}

fn pcrs_from_hex(p: &pb_formats::releaselog::Pcrs) -> Option<[[u8; PCR_LEN]; 3]> {
    let mut out = [[0u8; PCR_LEN]; 3];
    for (i, h) in [&p.pcr0, &p.pcr1, &p.pcr2].into_iter().enumerate() {
        out[i] = hex::decode(h).ok()?.try_into().ok()?;
    }
    Some(out)
}

/// the attestation root of this run, ONLY from the signed box config: `box_config`
/// must be the ACTIVATED box release's config in `rep` (verified under `trust_root`); without it,
/// the built-in AWS Nitro root. A non-AWS root (dev-only log only) is named on stderr. Errors carry
/// their exit code: an unreadable file is EXIT_ERROR (inconclusive), a refused binding EXIT_REFUSED.
pub fn attestation_root(
    rep: &LogReport,
    trust_root: &str,
    box_config: Option<&Path>,
) -> Result<(crate::attroot::AttestationRoot, Option<u64>), (u8, String)> {
    let io = |e: String| (EXIT_ERROR, e);
    let Some(p) = box_config else {
        return Ok((crate::attroot::AttestationRoot::aws().map_err(io)?, None));
    };
    let meta = std::fs::metadata(p).map_err(|e| io(format!("{}: {e}", clean(p.display()))))?;
    if !meta.is_file() || meta.len() > 1 << 20 {
        return Err(io(format!(
            "{}: not a regular file of at most 1 MiB",
            clean(p.display())
        )));
    }
    let bytes = std::fs::read(p).map_err(|e| io(format!("{}: {e}", clean(p.display()))))?;
    let b = crate::attroot::bind_box_config(rep, &Hash32(trust_root.trim().to_string()), &bytes)
        .map_err(|e| (EXIT_REFUSED, e))?;
    if let Some(line) = b.root.banner() {
        eprintln!(
            "{line} (box config {}, release seq {})",
            b.config_sha256.0, b.release_seq
        );
    }
    Ok((b.root, Some(b.release_seq)))
}

/// Prints an [`attestation_root`] failure as REFUSED (exit 1) or ERROR (exit 2, inconclusive).
fn att_root_exit((code, e): (u8, String)) -> ExitCode {
    let what = if code == EXIT_REFUSED {
        "REFUSED"
    } else {
        "ERROR"
    };
    eprintln!("{what}: attestation root: {}", clean(e));
    ExitCode::from(code)
}

/// A live box whose attestation verified against the release log: the activated version it
/// runs and what the attestation pins (TLS key, record key).
pub struct LiveBox {
    pub response: pb_formats::attestation::AttestationResponse,
    pub release_seq: u64,
    pub pcr0: String,
    pub attested: attestation::Attested,
    /// The root the attestation was verified against (from the signed box config).
    pub attestation_root: crate::attroot::AttestationRoot,
}

/// Fetches the live attestation of `host:port` with a fresh nonce and verifies it: the attestation root
/// of the signed box config (default the AWS Nitro root), PCR0 on the log's allow-list (activated, not switched off),
/// PCR0-2 equal to that activation, and the TLS key equal to the key on the same connection.
/// Err carries the exit code (`EXIT_REFUSED` or `EXIT_ERROR`); the message is already printed.
#[allow(clippy::too_many_arguments)]
pub fn attest_live(
    host: &str,
    port: u16,
    connect_to: Option<&str>,
    mirror: &Path,
    trust_root: &str,
    box_config: Option<&Path>,
    timeout_secs: u64,
) -> Result<LiveBox, ExitCode> {
    let rep = load_log(mirror, trust_root)?;
    let _ = print_alarms(&rep);
    let allowed = rep.pcr0_allow_list();
    if allowed.entries.is_empty() {
        eprintln!(
            "REFUSED: the release log allows no box version (none activated, or all switched off)"
        );
        return Err(ExitCode::from(EXIT_REFUSED));
    }
    let (att_root, bound_seq) =
        attestation_root(&rep, trust_root, box_config).map_err(att_root_exit)?;
    let root = att_root.der.clone();
    let mut nonce = [0u8; 32];
    if aws_lc_rs::rand::fill(&mut nonce).is_err() {
        eprintln!("no randomness for the nonce");
        return Err(ExitCode::from(EXIT_ERROR));
    }
    let fetched = live::fetch_attestation(
        host,
        port,
        connect_to,
        &nonce,
        Duration::from_secs(timeout_secs),
    )
    .map_err(|e| {
        // An unreachable or non-quantum-safe box is a failed check, not a pass.
        eprintln!("REFUSED: live box: {}", clean(&e));
        ExitCode::from(EXIT_REFUSED)
    })?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let roots = vec![root];
    // Which version is the box running? Read PCR0 from the (fully verified) document, then require
    // it on the allow-list (activated and not switched off) and compare PCR0-2 with that
    // version's activation. A rolled-back box running an earlier, still-allowed version passes; a
    // switched-off version is refused.
    let doc_pcr0 = fetched
        .response
        .document
        .decode()
        .map_err(|_| attestation::AttestRefusal::Malformed("document"))
        .and_then(|d| attestation::verify_document(&d, &roots, attestation::CheckTime::At(now_ms)))
        .map(|d| hex::encode(d.pcrs[&0]))
        .map_err(|r| {
            eprintln!("REFUSED: box attestation: {}", clean(&r));
            ExitCode::from(EXIT_REFUSED)
        })?;
    let Some(entry) = allowed.entries.iter().find(|e| e.pcr0 == doc_pcr0) else {
        eprintln!("REFUSED: the box runs pcr0 {doc_pcr0}, which the release log does not allow (not activated, or switched off)");
        return Err(ExitCode::from(EXIT_REFUSED));
    };
    let Some(act) = rep
        .activations
        .iter()
        .find(|a| a.seq == entry.activation_seq)
    else {
        eprintln!("REFUSED: allow-list and activations disagree");
        return Err(ExitCode::from(EXIT_REFUSED));
    };
    // the root was taken from the config of release `bound_seq`; a box running any other
    // activated release is not judged under that config's root.
    if let Some(seq) = bound_seq {
        if seq != act.release_seq {
            eprintln!(
                "REFUSED: the box runs release seq {}, but --box-config is release seq {seq}'s",
                act.release_seq
            );
            return Err(ExitCode::from(EXIT_REFUSED));
        }
    }
    let Some(pcrs) = pcrs_from_hex(&act.pcrs) else {
        eprintln!("REFUSED: activated release has malformed PCRs");
        return Err(ExitCode::from(EXIT_REFUSED));
    };
    let exp = Expect {
        roots: &roots,
        nonce: &nonce,
        pcrs: &pcrs,
        connection_spki_sha256: Some(&fetched.connection_spki_sha256),
        at_ms: now_ms,
    };
    match attestation::verify_attestation(&fetched.response, &exp) {
        Ok(attested) => Ok(LiveBox {
            response: fetched.response,
            release_seq: act.release_seq,
            pcr0: act.pcr0.clone(),
            attested,
            attestation_root: att_root,
        }),
        Err(r) => {
            eprintln!("REFUSED: box attestation: {}", clean(&r));
            Err(ExitCode::from(EXIT_REFUSED))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_box(
    host: &str,
    port: u16,
    connect_to: Option<&str>,
    mirror: &Path,
    trust_root: &str,
    box_config: Option<&Path>,
    timeout_secs: u64,
    json: bool,
    save_attestation: Option<&Path>,
) -> ExitCode {
    let b = match attest_live(
        host,
        port,
        connect_to,
        mirror,
        trust_root,
        box_config,
        timeout_secs,
    ) {
        Ok(b) => b,
        Err(c) => return c,
    };
    let a = &b.attested;
    // Plain `caphub verify` hands the verified response to the certificate check.
    if let Some(p) = save_attestation {
        let saved = pb_formats::canonical::canonical_bytes(&b.response)
            .map_err(|e| e.to_string())
            .and_then(|bytes| std::fs::write(p, bytes).map_err(|e| e.to_string()));
        if let Err(e) = saved {
            eprintln!(
                "cannot save the attestation to {}: {}",
                clean(p.display()),
                clean(e)
            );
            return ExitCode::from(EXIT_ERROR);
        }
    }
    if json {
        let v = serde_json::json!({
            "host": host,
            "release_seq": b.release_seq,
            "pcr0": b.pcr0,
            "module_id": a.module_id,
            "timestamp_ms": a.timestamp_ms,
            "tls_spki_sha256": a.tls_spki_sha256,
            "record_key_id": a.record_key_id,
            "attestation_root_sha256": b.attestation_root.sha256,
            "attestation_root_aws": b.attestation_root.aws,
        });
        println!("{}", serde_json::to_string_pretty(&v).expect("json"));
    } else {
        println!(
            "box OK: {host} runs activated release {} (pcr0 {})",
            b.release_seq, b.pcr0
        );
        println!(
            "tls key sha256 {} | record key {}",
            a.tls_spki_sha256.0, a.record_key_id.0
        );
        if let Some(line) = b.attestation_root.banner() {
            println!("{line}");
        }
    }
    ExitCode::SUCCESS
}

/// Kinds of box-signed files.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum FileKind {
    Identity,
    Key,
    RuleBook,
}

#[allow(clippy::too_many_arguments)]
fn verify_file(
    kind: FileKind,
    file: &Path,
    attestations: &[PathBuf],
    mirror: &Path,
    trust_root: &str,
    box_config: Option<&Path>,
    stored_at: i64,
) -> ExitCode {
    use crate::boxfile::verify_stored_box_file;
    use pb_formats::{identity::IdentityRecordFile, keys::KeyRecordFile, rulebook::RuleBookFile};
    if stored_at <= 0 {
        eprintln!("--stored-at must be the file's S3 LastModified in Unix ms (> 0)");
        return ExitCode::from(EXIT_ERROR);
    }
    let (rep, pins, _root) = match record_pins(attestations, mirror, trust_root, box_config) {
        Ok(x) => x,
        Err(c) => return c,
    };
    let bytes = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {}", file.display(), clean(&e));
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let r = match kind {
        FileKind::Identity => {
            verify_stored_box_file::<IdentityRecordFile>(&bytes, &pins, &rep, stored_at)
                .map(|(_, p)| p.clone())
        }
        FileKind::Key => verify_stored_box_file::<KeyRecordFile>(&bytes, &pins, &rep, stored_at)
            .map(|(_, p)| p.clone()),
        FileKind::RuleBook => {
            verify_stored_box_file::<RuleBookFile>(&bytes, &pins, &rep, stored_at)
                .map(|(_, p)| p.clone())
        }
    };
    match r {
        Ok(p) => {
            println!(
                "box signature OK: record key {} of box version pcr0 {}",
                p.record_key_id.0, p.pcr0
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("REFUSED: {}", clean(&e));
            ExitCode::from(EXIT_REFUSED)
        }
    }
}

/// Text that may come from an attacker (a box response, a mirror, a stored file) is printed only
/// without control characters and bounded, so nothing can drive the operator's terminal.
pub fn clean(s: impl std::fmt::Display) -> String {
    // Control characters are dropped; invisible format characters are shown as a visible escape,
    // so a refusal never reads as "x is not x" when the difference is a hidden character.
    const MAX: usize = 300;
    let mut out = String::new();
    let mut n = 0;
    for c in s.to_string().chars().filter(|c| !c.is_control()) {
        let piece = if invisible_format(c) {
            format!("\\u{{{:x}}}", c as u32)
        } else {
            c.to_string()
        };
        n += piece.chars().count();
        if n > MAX {
            break;
        }
        out.push_str(&piece);
    }
    out
}

/// Unicode format characters that reorder or hide text on screen (bidi overrides and isolates,
/// zero-width characters, BOM, soft hyphen, interlinear annotation), so attacker text cannot
/// display as something else.
fn invisible_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}'
        | '\u{2028}' | '\u{2029}' | '\u{E0000}'..='\u{E007F}'
        // Blank-rendering fillers, joiners and selectors, prepended concatenation marks.
        | '\u{034F}' | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}' | '\u{180B}'..='\u{180D}'
        | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}' | '\u{0600}'..='\u{0605}' | '\u{06DD}'
        | '\u{070F}' | '\u{08E2}' | '\u{110BD}' | '\u{110CD}' | '\u{1D173}'..='\u{1D17A}')
}

/// A keys host name: letters, digits, '.', '-' (it goes into the CT query unescaped).
fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}

#[allow(clippy::too_many_arguments)]
fn verify_cert(
    hosts: &[String],
    attestations: &[PathBuf],
    mirror: &Path,
    trust_root: &str,
    box_config: Option<&Path>,
    ct_dir: Option<&Path>,
    ct_endpoint: Option<&str>,
    certspotter: Option<&str>,
    timeout_secs: u64,
) -> ExitCode {
    if let Some(h) = hosts.iter().find(|h| !valid_host(h)) {
        eprintln!("--host {} is not a host name", clean(h));
        return ExitCode::from(EXIT_ERROR);
    }
    let rep = match load_log(mirror, trust_root) {
        Ok(r) => r,
        Err(c) => return c,
    };
    let root = match attestation_root(&rep, trust_root, box_config) {
        Ok((r, _)) => r,
        Err(e) => return att_root_exit(e),
    };
    judge_cert(
        hosts,
        attestations,
        mirror,
        trust_root,
        rep,
        root,
        ct_dir,
        ct_endpoint,
        certspotter,
        timeout_secs,
    )
}

/// `verify cert` after the log is verified and the attestation root resolved: which
/// keys are attested, and every logged certificate judged against them.
#[allow(clippy::too_many_arguments)]
fn judge_cert(
    hosts: &[String],
    attestations: &[PathBuf],
    mirror: &Path,
    trust_root: &str,
    rep: LogReport,
    root: crate::attroot::AttestationRoot,
    ct_dir: Option<&Path>,
    ct_endpoint: Option<&str>,
    certspotter: Option<&str>,
    timeout_secs: u64,
) -> ExitCode {
    use std::collections::BTreeSet;
    let roots = vec![root.der];
    // Attested TLS SPKI -> the PCR0(s) it was attested for (judges per certificate time).
    let mut attested: std::collections::BTreeMap<Hash32, BTreeSet<String>> = Default::default();
    for a in attestations {
        let resp = match std::fs::read(a)
            .map_err(|e| e.to_string())
            .and_then(|b| pb_formats::canonical::from_slice_checked(&b).map_err(|e| e.to_string()))
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!("cannot read {}: {}", clean(a.display()), clean(e));
                return ExitCode::from(EXIT_ERROR);
            }
        };
        match crate::cert::attested_tls_spki(&resp, &roots, &rep) {
            Ok((h, pcr0)) => {
                attested.entry(h).or_default().insert(pcr0);
            }
            Err(e) => eprintln!(
                "not an attested box key from {}: {}",
                clean(a.display()),
                clean(e)
            ),
        }
    }
    // Keys of earlier (now switched-off) versions, proven only by their archived attestations
    // (<mirror>/attestations/<pcr0>.json), each re-verified; a file that fails proves nothing.
    // Archives are release attestations: always the pinned AWS root, whatever --box-config names.
    let aws = match attestation::aws_nitro_root_der() {
        Ok(d) => vec![d],
        Err(e) => {
            eprintln!("cannot load the attestation root: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let (archived, problems) = crate::cert::archived_keys(mirror, &aws, &rep);
    for p in &problems {
        eprintln!(
            "archived attestation not usable (its certificates alarm): {}",
            clean(p)
        );
    }
    if attested.is_empty() && archived.is_empty() {
        eprintln!("no attested box TLS key: cannot judge any certificate");
        return ExitCode::from(EXIT_ERROR);
    }
    let t = Duration::from_secs(timeout_secs);
    let certs = match (ct_dir, ct_endpoint, certspotter) {
        (Some(d), None, None) => crate::cert::certs_from_dir(d),
        (None, crt, cs) if crt.is_some() || cs.is_some() => {
            // Two public sources: the judgement counts if either answers (one is often down).
            let mut results = Vec::new();
            if let Some(u) = crt {
                results.push(("crt.sh", crate::ct::fetch_logged(u, hosts, t)));
            }
            if let Some(u) = cs {
                results.push(("certspotter", crate::ct::fetch_certspotter(u, hosts, t)));
            }
            crate::ct::merge_sources(results)
        }
        _ => Err("give --ct-dir, or --ct-endpoint and/or --certspotter".into()),
    };
    let certs = match certs {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot read the certificate logs: {}", clean(e));
            return ExitCode::from(EXIT_ERROR);
        }
    };
    // A live keys host has at least its own attested certificate logged: none = we did not look.
    if certs.is_empty() {
        eprintln!("no logged certificate found: cannot judge (empty source)");
        return ExitCode::from(EXIT_ERROR);
    }
    // Pinned certificates of a built-in log (by its trust root): reported, not alarms.
    let known = crate::publog::known_certs(trust_root);
    let j = crate::cert::judge_certs(&certs, &attested, &rep, hosts, known, &archived);
    for (u, why) in &j.known {
        eprintln!(
            "known: {why}: {} (subject {})",
            clean(&u.source),
            clean(&u.subject)
        );
    }
    println!(
        "{} logged certificate(s) checked against {} attested box key(s) and {} archived one(s), by issue time",
        certs.len(),
        attested.len(),
        archived.len()
    );
    // wildcards issued before the keys host went live are history, reported once.
    for u in &j.historic {
        eprintln!(
            "historic: wildcard issued before the keys host went live: {} (subject {})",
            clean(&u.source),
            clean(&u.subject)
        );
    }
    let bad = j.unexpected;
    if bad.is_empty() {
        return ExitCode::SUCCESS;
    }
    for u in &bad {
        let spki = u
            .spki_sha256
            .as_ref()
            .map(|h| h.0.as_str())
            .unwrap_or("<unparseable>");
        eprintln!("ALARM: certificate not issued for an attested box key: {} (spki sha256 {spki}, subject {})", clean(&u.source), clean(&u.subject));
    }
    ExitCode::from(EXIT_REFUSED)
}

pub struct StreamOpts {
    pub dir: PathBuf,
    pub stream: String,
    pub env: Option<crate::ledger::pins::LedgerEnv>,
    pub root_key_pin_file: Option<PathBuf>,
    pub attestations: Vec<PathBuf>,
    pub mirror: Option<PathBuf>,
    pub trust_root: Option<String>,
    pub box_config: Option<PathBuf>,
    pub legacy_leaf_domain: Option<String>,
}

/// The line every run with `--root-key-pin-file` prints first and last: the pin is configuration, so its exact bytes are named and it can never be
/// mistaken for a run against a pin built into this release.
pub fn pin_file_line(pin_bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "pin: FILE {}, not the built-in pin",
        hex::encode(Sha256::digest(pin_bytes))
    )
}

fn verify_stream_cmd(o: &StreamOpts) -> ExitCode {
    // A pin file is read ONCE: the bytes named in the line are the bytes verified with.
    let file_pin = match (o.env, &o.root_key_pin_file) {
        (None, Some(p)) => match std::fs::read(p) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!(
                    "cannot read the root key pin {}: {}",
                    clean(p.display()),
                    clean(e)
                );
                return ExitCode::from(EXIT_ERROR);
            }
        },
        _ => None,
    };
    let Some(bytes) = file_pin else {
        return verify_stream_inner(o, None);
    };
    let line = pin_file_line(&bytes);
    println!("{line}");
    eprintln!("{line}");
    let code = verify_stream_inner(o, Some(bytes));
    println!("{line}");
    eprintln!("{line}");
    code
}

fn verify_stream_inner(o: &StreamOpts, file_pin: Option<Vec<u8>>) -> ExitCode {
    use crate::ledger::{core::Profile, epoch, offline, stream};
    use std::collections::BTreeMap;
    // Gaps only a chain read can close (exit 4 when they are the only ones), and all others (3).
    let mut gaps: Vec<String> = Vec::new();
    let mut chain_gaps: Vec<String> = Vec::new();
    let legacy_leaf_domain = o.legacy_leaf_domain.as_deref();
    let profile = match legacy_leaf_domain {
        Some(d) => Profile::Legacy {
            leaf_domain: d.as_bytes().to_vec(),
        },
        None => Profile::V49,
    };
    // the ledger root key is built into the release; a pin file is reported as a gap.
    let pin_bytes: Vec<u8> = match (o.env, &o.root_key_pin_file) {
        (Some(env), None) => match crate::ledger::pins::built_in(env) {
            Some(j) => j.as_bytes().to_vec(),
            None => {
                eprintln!(
                    "this caphub was built without a ledger root key for {}; nothing was verified",
                    env.name()
                );
                return ExitCode::from(EXIT_ERROR);
            }
        },
        (None, Some(p)) => match file_pin {
            Some(b) => {
                gaps.push(format!(
                    "ledger root key read from {}, not the key built into this release",
                    clean(p.display())
                ));
                b
            }
            None => {
                eprintln!("the root key pin {} was not read", clean(p.display()));
                return ExitCode::from(EXIT_ERROR);
            }
        },
        _ => {
            eprintln!("give exactly one of --env and --root-key-pin-file");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    // l.538: a pin file (and a built-in pin, the same release file) is the canonical
    // LedgerRootKeyPin bytes plus exactly one "\n", checked byte-exact.
    let pin = match crate::ledger::pins::parse_pin_file(&pin_bytes) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("the ledger root key pin is not valid: {}", clean(e));
            return ExitCode::from(EXIT_ERROR);
        }
    };
    if let Err(e) = crate::ledger::epoch::check_pin(&pin) {
        eprintln!("the ledger root key pin is not valid: {e}");
        return ExitCode::from(EXIT_ERROR);
    }
    let d = match offline::load(&o.dir) {
        Ok(d) => d,
        // Malformed or contradictory content from the ledger is a refusal (a watcher alarms on 1);
        // a local download that cannot be read is "could not run".
        Err(offline::LoadError::Served(e)) => {
            eprintln!("REFUSED: the ledger served malformed data: {}", clean(e));
            return ExitCode::from(EXIT_REFUSED);
        }
        Err(e) => {
            eprintln!("cannot read the downloaded stream: {}", clean(e));
            return ExitCode::from(EXIT_ERROR);
        }
    };
    // The stream the user expects, never only the name the ledger served.
    if d.stream != o.stream {
        eprintln!(
            "REFUSED: the download is for stream {}, not the expected {}",
            clean(&d.stream),
            clean(&o.stream)
        );
        return ExitCode::from(EXIT_REFUSED);
    }
    let recs = match stream::verify_stream(&profile, &d.stream, &d.tag_key, d.head, &d.records) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("REFUSED: stream {}: {}", clean(&d.stream), clean(e));
            return ExitCode::from(EXIT_REFUSED);
        }
    };
    if legacy_leaf_domain.is_some() {
        gaps.push("current ledger formulas not used: verified with pb-ledger's older formulas (--legacy-leaf-domain)".into());
    }
    let pending = recs.iter().filter(|r| r.epoch.is_none()).count();
    if pending > 0 {
        gaps.push(format!("{pending} record(s) not yet in a published epoch"));
    }
    // Every downloaded epoch whose signed root verifies, with its leaf set if downloaded: the
    // records' own epochs and any others (used to find withheld or equivocated records).
    let mut verified: BTreeMap<u64, (epoch::EpochFacts, Option<crate::ledger::core::LeafSet>)> =
        BTreeMap::new();
    for (n, root) in &d.roots {
        let f = match epoch::verify_epoch_root(root, &pin) {
            Ok(f) if f.n == *n => f,
            Ok(_) => {
                eprintln!("REFUSED: epoch {n}: root file is for another epoch");
                return ExitCode::from(EXIT_REFUSED);
            }
            Err(e) => {
                eprintln!("REFUSED: epoch {n}: {}", clean(e));
                return ExitCode::from(EXIT_REFUSED);
            }
        };
        let ls = match d
            .leafsets
            .get(n)
            .map(|file| epoch::check_leaf_set(&f, file))
        {
            None => None,
            Some(Ok(l)) => Some(l),
            Some(Err(e)) => {
                eprintln!("REFUSED: {}", clean(e));
                return ExitCode::from(EXIT_REFUSED);
            }
        };
        verified.insert(*n, (f, ls));
    }
    let mut by_epoch: BTreeMap<u64, Vec<&stream::VerifiedRecord>> = BTreeMap::new();
    for r in &recs {
        if let Some(n) = r.epoch {
            by_epoch.entry(n).or_default().push(r);
        }
    }
    let mut anchored_epochs = 0usize;
    let mut anchored = 0usize;
    for (n, rs) in &by_epoch {
        match verified.get(n) {
            // never reported as passed.
            None => gaps.push(format!(
                "epoch {n}: root authenticity not available (no signed root)"
            )),
            Some((_, None)) => gaps.push(format!("epoch {n}: leaf set not available")),
            Some((f, Some(ls))) => {
                for r in rs {
                    if let Err(e) = epoch::check_inclusion(r, f, ls) {
                        eprintln!("REFUSED: {}", clean(e));
                        return ExitCode::from(EXIT_REFUSED);
                    }
                }
                anchored_epochs += 1;
                anchored += rs.len();
            }
        }
    }
    // Where each of this stream's tags sits in the verified leaf sets. A tag in two epochs, a record
    // served as pending or under another epoch than the one holding its tag, and a record past the
    // served end whose tag is anchored (withheld) are all faults (pb-ledger verify: equivocation,
    // IndexedHead probe of 16 seqs).
    let mut found: BTreeMap<crate::ledger::core::H, (u64, crate::ledger::core::H)> =
        BTreeMap::new();
    let last = recs.len() as u64;
    let probe: Vec<(u64, crate::ledger::core::H)> = (1..=last + 16)
        .map(|seq| (seq, crate::ledger::core::tag(&d.tag_key, seq)))
        .collect();
    for (n, (_, ls)) in &verified {
        let Some(ls) = ls else { continue };
        for (_, t) in &probe {
            if let Ok(i) = ls.pairs.binary_search_by(|p| p.0.cmp(t)) {
                if found.insert(*t, (*n, ls.pairs[i].1)).is_some() {
                    eprintln!(
                        "REFUSED: one record tag appears in two epochs' leaf sets (equivocation)"
                    );
                    return ExitCode::from(EXIT_REFUSED);
                }
            }
        }
    }
    // Epochs along the stream as served, or as found for pending records whose page predates the
    // root: they must never go backwards (pb-ledger verify: "epoch is before").
    let mut prev_epoch: Option<u64> = None;
    for (seq, t) in &probe {
        let found_here = found.get(t);
        let Some(r) = recs.get((*seq - 1) as usize) else {
            if let Some((n, _)) = found_here {
                eprintln!(
                    "REFUSED: seq {seq} is anchored in epoch {n} but was not served (withheld). If the \
                     pages were downloaded before the roots and leaf sets, download the pages again \
                     (roots and leaf sets first, then pages) and re-run."
                );
                return ExitCode::from(EXIT_REFUSED);
            }
            continue;
        };
        let effective = match found_here {
            None => r.epoch,
            // Served as pending, but its exact leaf is in a later-downloaded epoch: the page is
            // older than the root, not a fault.
            Some((n, leaf)) if r.epoch.is_none() && r.leaf == *leaf => Some(*n),
            Some((n, leaf)) if r.epoch != Some(*n) || r.leaf != *leaf => {
                eprintln!(
                    "REFUSED: seq {seq}: epoch {n}'s leaf set holds a different record or epoch than served (equivocation)"
                );
                return ExitCode::from(EXIT_REFUSED);
            }
            Some((n, _)) => Some(*n),
        };
        if let (Some(p), Some(e)) = (prev_epoch, effective) {
            if e < p {
                eprintln!(
                    "REFUSED: seq {seq}: epoch {e} is before the previous record's epoch {p}"
                );
                return ExitCode::from(EXIT_REFUSED);
            }
        }
        prev_epoch = prev_epoch.max(effective);
    }
    // Withheld records are found only in downloaded, verified leaf sets. Every epoch up to the
    // newest downloaded root is known offline, so a missing one is a real gap; only epochs after
    // it need the chain (which knows the latest epoch).
    let last_root = d.roots.keys().max().copied().unwrap_or(0);
    let missing: Vec<u64> = (1..=last_root)
        .filter(|n| !matches!(verified.get(n), Some((_, Some(_)))))
        .collect();
    if last_root == 0 {
        gaps.push(
            "completeness (withheld records) not checked: no verified leaf set downloaded".into(),
        );
    } else if !missing.is_empty() {
        gaps.push(format!(
            "completeness: epoch(s) {missing:?} have no verified root with its leaf set, so records withheld there are not detected"
        ));
    }
    if last_root > 0 {
        chain_gaps.push(format!(
            "completeness after epoch {last_root} (the latest epoch comes from the chain)"
        ));
    }
    let key_anchored = recs
        .first()
        .and_then(|r| r.epoch)
        .is_some_and(|n| matches!(verified.get(&n), Some((_, Some(_)))));
    if !key_anchored {
        gaps.push("tag key not anchored: record 1 is not in a verified epoch, so the whole stream rests on the served tag key".into());
    }
    // (b), (c) were checked per record by verify_stream; (d) needs pins from verified
    // attestations of activated box versions.
    let box_records: Vec<(u64, serde_json::Value)> = d
        .records
        .iter()
        .filter_map(|r| {
            let e: serde_json::Value = serde_json::from_str(r.event.get()).ok()?;
            (e.get("type")?.as_str()? == "box.record")
                .then(|| (r.seq, e["payload"]["record"].clone()))
        })
        .collect();
    let mut boxes_signed = 0usize;
    if !box_records.is_empty() {
        if o.attestations.is_empty() {
            gaps.push(format!(
                "{} box record(s): box signature and PCR0 pin (d); give --attestation, --mirror and --trust-root",
                box_records.len()
            ));
        } else {
            let (Some(mirror), Some(trust_root)) = (&o.mirror, &o.trust_root) else {
                eprintln!("--attestation needs --mirror and --trust-root");
                return ExitCode::from(EXIT_ERROR);
            };
            let (rep, pins, root) =
                match record_pins(&o.attestations, mirror, trust_root, o.box_config.as_deref()) {
                    Ok(x) => x,
                    Err(c) => return c,
                };
            if let Some(line) = root.banner() {
                gaps.push(format!("box record keys pinned under {line}"));
            }
            let mut signing_pcr0s = std::collections::BTreeSet::new();
            for (seq, rec) in &box_records {
                let r: pb_formats::record::BoxRecord = match serde_json::to_vec(rec)
                    .map_err(|e| e.to_string())
                    .and_then(|b| {
                        pb_formats::canonical::from_slice_checked(&b).map_err(|e| e.to_string())
                    }) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("REFUSED: seq {seq}: not a valid box record: {}", clean(e));
                        return ExitCode::from(EXIT_REFUSED);
                    }
                };
                match crate::boxfile::verify_box_record(&r, &pins) {
                    Ok(p) => {
                        signing_pcr0s.insert(p.pcr0.clone());
                    }
                    Err(e) => {
                        eprintln!("REFUSED: seq {seq}: box record: {}", clean(e));
                        return ExitCode::from(EXIT_REFUSED);
                    }
                }
            }
            boxes_signed = box_records.len();
            // A record's own `at` is the box's word, so a switched-off version could back-date
            // records: until records are bounded by their epochs' closed_at against the off
            // periods, any signing version with an off switch is a gap.
            let off: Vec<&String> = signing_pcr0s
                .iter()
                .filter(|p| rep.box_versions_off.contains_key(p.as_str()))
                .collect();
            if !off.is_empty() {
                gaps.push(format!(
                    "box records signed by switched-off version(s) {off:?}: their off periods were not applied"
                ));
            }
        }
    }
    // The anchor-hash chain needs every epoch from 1; a stream touches only some.
    let max = d.roots.keys().max().copied().unwrap_or(0);
    if (1..=max).all(|n| verified.contains_key(&n)) {
        let all: Vec<_> = verified.values().map(|v| v.0.clone()).collect();
        if !all.is_empty() {
            if let Err(e) = epoch::check_anchor_chain(&all) {
                eprintln!("REFUSED: {}", clean(e));
                return ExitCode::from(EXIT_REFUSED);
            }
        }
    } else {
        gaps.push("anchor-hash chain not checked (roots for earlier epochs not downloaded)".into());
    }
    // the on-chain cross-check (LedgerRootAnchor via ≥ 2 RPC providers) is not read here.
    chain_gaps.push(
        "on-chain anchor: the signed roots are only the word of Caphub's own ledger root \
         key; history rewrites and per-viewer equivocation are not detected until the chain is read"
            .into(),
    );
    // Never "anchored" before the chain is read: the roots are signed, not anchored.
    println!(
        "stream {}: {} record(s) chain-consistent; {} in {} epoch(s) with signed roots verified and \
         inclusion proven; chain anchoring NOT checked",
        clean(&d.stream),
        recs.len(),
        anchored,
        anchored_epochs
    );
    if boxes_signed > 0 {
        println!(
            "{boxes_signed} box record(s): signature and PCR0 verified against attested box versions"
        );
    }
    for g in &gaps {
        eprintln!("NOT CHECKED: {g}");
    }
    for g in &chain_gaps {
        eprintln!("NOT CHECKED (needs the chain): {g}");
    }
    ExitCode::from(if gaps.is_empty() {
        EXIT_CHAIN_UNCHECKED
    } else {
        EXIT_ALARMS
    })
}

/// Record keys pinned from stored attestations: each verified against the
/// attestation root and an activated box version of the verified release log. An attestation that
/// does not pin is reported; what needed it then fails on its own.
fn record_pins(
    attestations: &[PathBuf],
    mirror: &Path,
    trust_root: &str,
    box_config: Option<&Path>,
) -> Result<
    (
        LogReport,
        Vec<pb_formats::record::PinnedRecordKey>,
        crate::attroot::AttestationRoot,
    ),
    ExitCode,
> {
    use crate::boxfile::pin_from_attestation;
    let rep = load_log(mirror, trust_root)?;
    let att_root = match attestation_root(&rep, trust_root, box_config) {
        Ok((r, _)) => r,
        Err(e) => return Err(att_root_exit(e)),
    };
    let root = vec![att_root.der.clone()];
    let mut pins = Vec::new();
    for a in attestations {
        let resp = match std::fs::read(a)
            .map_err(|e| e.to_string())
            .and_then(|b| pb_formats::canonical::from_slice_checked(&b).map_err(|e| e.to_string()))
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!("cannot read {}: {}", a.display(), clean(&e));
                return Err(ExitCode::from(EXIT_ERROR));
            }
        };
        match pin_from_attestation(&resp, &root, &rep) {
            Ok(p) => pins.push(p),
            Err(e) => eprintln!("no pin from {}: {}", a.display(), clean(&e)),
        }
    }
    Ok((rep, pins, att_root))
}

fn verify_rebuild(
    mirror: &Path,
    trust_root: &str,
    log: &str,
    manifest: &Path,
    release_seq: Option<u64>,
) -> ExitCode {
    use pb_formats::releaselog::BuildManifest;
    // The same replay and alarms as `verify release`: a rebuild is never "OK" over a log that
    // release verification would flag.
    let rep = match load_log(mirror, trust_root) {
        Ok(r) => r,
        Err(c) => return c,
    };
    let root = Hash32(trust_root.trim().to_ascii_lowercase());
    let entries = match source::read_mirror(mirror) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("cannot read release log: {}", clean(e));
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let applied = match crate::rebuild::applied_entries(&entries, &root) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("cannot verify the release log: {}", clean(e));
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let current = rep.activations.last().map(|a| a.release_seq);
    let seq = release_seq.or(current);
    let Some(release) = seq.and_then(|s| applied.get(&s)) else {
        eprintln!("no such valid release entry (give --release-seq, or the log activates nothing)");
        return ExitCode::from(EXIT_ERROR);
    };
    let m: BuildManifest = match std::fs::read(manifest)
        .map_err(|e| e.to_string())
        .and_then(|b| pb_formats::canonical::from_slice_checked(&b).map_err(|e| e.to_string()))
    {
        Ok(m) => m,
        Err(e) => {
            eprintln!(
                "cannot read the build manifest {}: {}",
                clean(manifest.display()),
                clean(e)
            );
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let bad = crate::rebuild::compare(&m, release, log, &root);
    if bad.is_empty() {
        println!(
            "rebuild OK: the build reproduces release {} ({} log, commit {}, pcr0 {})",
            release.seq,
            log,
            clean(&m.commit),
            clean(&m.pcrs.pcr0)
        );
        let mut settled = print_alarms(&rep) == AlarmLevel::None && rep.fresh;
        if current != Some(release.seq) {
            eprintln!(
                "NOTE: release {} is not the release of the newest activation{}",
                release.seq,
                current.map(|c| format!(" ({c})")).unwrap_or_default()
            );
            settled = false;
        }
        if !rep.fresh {
            eprintln!("NOTE: the release log was not read to its end");
        }
        return if settled {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(EXIT_ALARMS)
        };
    }
    for b in &bad {
        eprintln!("MISMATCH: {b}");
    }
    eprintln!(
        "REFUSED: the build does not reproduce release {}",
        release.seq
    );
    ExitCode::from(EXIT_REFUSED)
}

#[cfg(test)]
mod alarm_level_tests {
    use super::*;
    use pb_releaselog::{Alarm, AlarmKind, EnrolRefusal, Invalid};

    fn report(kinds: Vec<AlarmKind>) -> LogReport {
        let alarms: Vec<Alarm> = kinds
            .into_iter()
            .enumerate()
            .map(|(i, kind)| Alarm {
                key: i as u64 + 2,
                stored_hash: None,
                kind,
            })
            .collect();
        LogReport {
            log_id: Hash32::of(b"log"),
            head_seq: 1,
            head_hash: Hash32::of(b"h"),
            keys_read: 1 + alarms.len() as u64,
            key_set_version: 1,
            activations: vec![],
            switched_off: vec![],
            alarms_total: alarms.len() as u64,
            alarms,
            equivocations_total: 0,
            first_equivocation: None,
            single_signer_forks: Default::default(),
            signed_refused_first: 0,
            enrolled_servers: Default::default(),
            break_glass: vec![],
            break_glass_total: 0,
            integrations: Default::default(),
            stray_keys: vec![],
            beyond_end: vec![],
            fresh: true,
            releases: Default::default(),
            dev_passed: vec![],
            dev_runner_since: None,
            last_off_all: None,
            last_off_box_version: Default::default(),
            box_versions_off: Default::default(),
            box_version_periods: Default::default(),
        }
    }

    /// A valid, signed enrol/revoke that changed nothing is the
    /// signers' act, exit 3; junk alone stays exit 5. Guards the no-op list in print_alarms.
    #[test]
    fn enrol_refused_is_real_junk_is_noop() {
        let refused = AlarmKind::EnrolRefused {
            seq: 2,
            server_id: "pb-1".into(),
            reason: EnrolRefusal::NotEnrolled,
        };
        let junk = AlarmKind::Ignored {
            reason: Invalid::NonCanonical,
        };
        assert_eq!(print_alarms(&report(vec![refused])), AlarmLevel::Real);
        assert_eq!(print_alarms(&report(vec![junk])), AlarmLevel::NoOpOnly);
    }
}

/// cfg(test) only: the caphub CLI tests' dev-root fixtures (signed log mirror, NSM double under a
/// THROWAWAY root), shared rather than copied.
#[cfg(test)]
#[path = "../../caphub/tests/common/devroot.rs"]
mod cli_test_devroot;

/// The CLI's own judging of `verify cert` (the keys-page certificate). The command line is parsed by clap into `VerifyCmd::Cert` exactly as `caphub verify
/// cert` gets it. The positive paths need an attestation that verifies, which only a THROWAWAY
/// dev root can give a test, and a built binary never accepts that root off the dev-only log
/// those call the inner judge `judge_cert` with that root (built here). The AWS-root
/// case goes through `run` unchanged. Shipped functions carry no test code.
#[cfg(test)]
mod cli_judging_tests {
    use super::cli_test_devroot::*;
    use super::*;
    use clap::Parser;

    /// The `caphub verify <cmd>` command line (the binary's own wrapper lives in caphub).
    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        cmd: VerifyCmd,
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("caphub-clijudge-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn issued_in(y: i32, names: Vec<String>) -> rcgen::CertificateParams {
        let mut p = rcgen::CertificateParams::new(names).unwrap();
        p.not_before = rcgen::date_time_ymd(y, 1, 1);
        p.not_after = rcgen::date_time_ymd(2030, 1, 1);
        p
    }

    fn rogue() -> rcgen::Certificate {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        issued_in(2027, vec!["keys.capcore.dev".to_string()])
            .self_signed(&kp)
            .unwrap()
    }

    /// A signed log activating PCR (2026-12-15), an attestation under a THROWAWAY root binding
    /// the TLS key of `ct/good.der` (issued 2027-01-01, after the activation); returns the dir,
    /// the log's trust root and the NSM double.
    fn cert_case(name: &str) -> (PathBuf, String, Nsm) {
        let d = tmp(name);
        let root = mirror(&d.join("log"), &hex::encode(PCR));
        let n = nsm(&d);
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let good = issued_in(2027, vec!["keys.capcore.dev".to_string()])
            .self_signed(&kp)
            .unwrap();
        let spki = crate::live::spki_sha256(good.der()).unwrap();
        std::fs::write(
            d.join("att.json"),
            serde_json::to_vec(&n.response(&[1u8; 32], &spki)).unwrap(),
        )
        .unwrap();
        std::fs::create_dir_all(d.join("ct")).unwrap();
        std::fs::write(d.join("ct/good.der"), good.der()).unwrap();
        (d, root, n)
    }

    /// `verify cert --host keys.capcore.dev --attestation d/att.json --mirror d/log --trust-root
    /// root --ct-dir d/ct`, parsed by clap. With `test_root`, the log is verified as the CLI does
    /// and `judge_cert` runs under the NSM double's THROWAWAY root; without, the whole command
    /// runs through `run` (built-in AWS root, no --box-config).
    fn run_cert(d: &Path, root: &str, test_root: Option<&Nsm>) -> String {
        let (att, log, ct) = (d.join("att.json"), d.join("log"), d.join("ct"));
        let argv: Vec<std::ffi::OsString> = vec![
            "verify".into(),
            "cert".into(),
            "--host".into(),
            "keys.capcore.dev".into(),
            "--attestation".into(),
            att.into(),
            "--mirror".into(),
            log.into(),
            "--trust-root".into(),
            root.into(),
            "--ct-dir".into(),
            ct.into(),
        ];
        let cmd = Cli::try_parse_from(argv).unwrap().cmd;
        let Some(n) = test_root else {
            return format!("{:?}", run(cmd));
        };
        let VerifyCmd::Cert {
            hosts,
            attestations,
            mirror,
            trust_root,
            box_config,
            ct_dir,
            ct_endpoint,
            certspotter,
            timeout_secs,
        } = cmd
        else {
            panic!("not verify cert");
        };
        assert!(box_config.is_none());
        let rep = load_log(&mirror, &trust_root).unwrap_or_else(|_| panic!("log refused"));
        let throwaway = crate::attroot::AttestationRoot {
            der: n.root_der.clone(),
            sha256: Hash32::of(&n.root_der),
            aws: false,
            subject: "pb-devroot-test (cfg(test) only)".into(),
        };
        format!(
            "{:?}",
            judge_cert(
                &hosts,
                &attestations,
                &mirror,
                &trust_root,
                rep,
                throwaway,
                ct_dir.as_deref(),
                ct_endpoint.as_deref(),
                certspotter.as_deref(),
                timeout_secs,
            )
        )
    }

    fn exit(c: u8) -> String {
        format!("{:?}", ExitCode::from(c))
    }

    #[test]
    fn spec_watchers_cert_only_attested_keys_logged_exits_0() {
        let (d, root, n) = cert_case("ok");
        assert_eq!(run_cert(&d, &root, Some(&n)), exit(0));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_watchers_cert_unattested_key_in_ct_log_alarms_exits_1() {
        let (d, root, n) = cert_case("rogue");
        // Someone obtained a publicly trusted certificate for the keys host with their own key;
        // an unparseable file beside it is listed, never skipped.
        std::fs::write(d.join("ct/rogue.pem"), rogue().pem()).unwrap();
        std::fs::write(d.join("ct/garbage.der"), b"not a certificate").unwrap();
        assert_eq!(run_cert(&d, &root, Some(&n)), exit(EXIT_REFUSED));
        // The judgement itself names both (the CLI prints these lines).
        let certs = crate::cert::certs_from_dir(&d.join("ct")).unwrap();
        let bad: Vec<String> = certs
            .iter()
            .filter(|c| !c.source.contains("good"))
            .map(|c| c.source.clone())
            .collect();
        assert!(bad.iter().any(|s| s.contains("rogue.pem")), "{bad:?}");
        assert!(bad.iter().any(|s| s.contains("garbage.der")), "{bad:?}");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn spec_watchers_cert_review_case_and_cer_extensions_are_read_and_trailing_der_alarms() {
        let (d, root, n) = cert_case("ext");
        let good = std::fs::read(d.join("ct/good.der")).unwrap();
        // Upper-case extension and .cer are certificate files, so they are checked (and pass).
        std::fs::rename(d.join("ct/good.der"), d.join("ct/good.CER")).unwrap();
        assert_eq!(run_cert(&d, &root, Some(&n)), exit(0));
        // An attested certificate followed by another one in the same DER file alarms.
        std::fs::write(
            d.join("ct/both.DER"),
            [good, rogue().der().to_vec()].concat(),
        )
        .unwrap();
        assert_eq!(run_cert(&d, &root, Some(&n)), exit(EXIT_REFUSED));
        std::fs::remove_dir_all(d).unwrap();
    }

    /// the stand-in (throwaway-root) attestation never chains to the
    /// built-in AWS root. The same case that passes under its own root (above) proves no key
    /// without it: the CLI cannot judge (exit 2), and never passes.
    #[test]
    fn spec_formats_13_8_throwaway_root_attestation_proves_nothing_under_the_aws_root() {
        let (d, root, _n) = cert_case("aws");
        assert_eq!(run_cert(&d, &root, None), exit(EXIT_ERROR));
        // A rogue certificate beside it changes nothing: still no verdict, never a pass.
        std::fs::write(d.join("ct/rogue.pem"), rogue().pem()).unwrap();
        assert_eq!(run_cert(&d, &root, None), exit(EXIT_ERROR));
        std::fs::remove_dir_all(d).unwrap();
    }
}
