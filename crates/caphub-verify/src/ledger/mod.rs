//! Proof-ledger verification for `caphub verify stream`.
//! Pure functions over downloaded data; no I/O.

pub mod boxevent;
pub mod core;
pub mod epoch;
pub mod jcs;
pub mod offline;
pub mod pins;
pub mod stream;
