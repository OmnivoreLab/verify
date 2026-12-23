//! caphub-s3: the release-log bucket as every caphub tool reads and writes it.
//!
//! [`rules`] holds the shared, network-free rules (listing, oldest version, checksums) that turn
//! a listing plus fetched objects into pb-releaselog `StoredEntry` values; the local mirror
//! (caphub-verify) and the live client both go through them, so they cannot drift.

pub mod aws_json;
pub mod client;
mod http_agent;
pub mod rules;
