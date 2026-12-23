//! caphub-release: the release tooling behind `caphub sign …`.
//! The `caphub` binary (cli-verify's) registers
//! [`cli::SignCmd`].
//!
//! Every entry is checked by dry-running it through pb-releaselog, the readers' own rules, before
//! it is uploaded. No private key is ever written inside a git work tree.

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
