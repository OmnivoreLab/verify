//! `caphub verify`: independent checks anyone can run without us: the release
//! log, the live box and the proof ledger. Shared formats come from `pb-formats`; release-log rules from
//! `pb-releaselog` (the same code the box runs).

pub mod attestation;
pub mod attroot;
pub mod awsroots;
pub mod boxfile;
pub mod cert;
pub mod cli;
pub mod ct;
pub mod ledger;
pub mod live;
pub mod publog;
pub mod rebuild;
pub mod source;

// cfg(test) only: the CLI judging tests (cli.rs) reuse the caphub CLI tests' dev-root fixtures,
// which name this crate as `caphub_verify`. Not compiled into any build.
#[cfg(test)]
extern crate self as caphub_verify;
