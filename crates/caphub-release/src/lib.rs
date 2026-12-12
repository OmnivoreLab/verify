//! caphub-release: the release tooling behind `caphub sign …` (SPEC "Release flow"; FORMATS §7,
//! §16, §18, §24, §28, §35, §46, §49). The `caphub` binary (cli-verify's) registers
//! [`cli::SignCmd`].
//!
//! Every entry is checked by dry-running it through pb-releaselog, the readers' own rules, before
//! it is uploaded. No private key is ever written inside a git work tree (§13.8, §61.8).

pub mod archive;
pub mod cli;
pub mod draft;
pub mod genesis;
pub mod keys;
pub mod kinds;
pub mod log;
pub mod pins;
pub mod publish;
pub mod relfiles;
pub mod s3store;
pub mod store;

#[cfg(test)]
mod tests;
