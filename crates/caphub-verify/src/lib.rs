//! `caphub verify`: independent checks anyone can run without us (SPEC "Release flow",
//! "Watchers", "Proof Ledger"). Shared formats come from `pb-formats`; release-log rules from
//! `pb-releaselog` (the same code the box runs).

pub mod attestation;
pub mod boxfile;
pub mod cert;
pub mod cli;
pub mod ct;
pub mod ledger;
pub mod live;
pub mod publog;
pub mod rebuild;
pub mod source;
