//! The `caphub` tool. This binary only wires subcommands; the logic lives in the library crates:
//! `caphub-verify` (verify), `caphub-release` (sign), and `caphub-watch` (watch).

use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod watch;
mod watch_kms;

#[derive(Debug, Parser)]
#[command(
    name = "caphub",
    version,
    about = "PB: sign, verify and watch releases, boxes and ledgers"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

// Parsed once per process; the watcher's many config flags make its variant large, harmlessly.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
enum Cmd {
    /// Independent verification. Without a subcommand: the full check of the public log, the live box
    /// and the certificate logs. Subcommands: release log, rebuilds, box, files, certificates, ledger.
    Verify(caphub_verify::cli::VerifyArgs),
    /// Release signing: key generation, genesis, drafts, threshold signatures, publishing, pins.
    #[command(subcommand)]
    Sign(caphub_release::cli::SignCmd),
    /// The watcher: one pass over the release log, CloudTrail and, with --ledger-url, the
    /// ledger-fed KMS checks.
    #[command(subcommand)]
    Watch(watch::WatchCmd),
}

fn main() -> ExitCode {
    match Cli::parse().cmd {
        Cmd::Verify(a) => caphub_verify::cli::run_args(a),
        Cmd::Sign(c) => caphub_release::cli::run(c),
        Cmd::Watch(c) => watch::run(c),
    }
}
