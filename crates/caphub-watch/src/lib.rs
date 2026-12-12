//! `caphub watch`: the PB watcher.
//!
//! The alarm contract is `ALARMS.md`. Code and tests cite its `W-` ids.
//! Each check is a pure function of its inputs, and the I/O (CloudTrail delivery, ledger reader, release
//! log, live box) sits behind source traits. That way every check can be tested on fixtures, and AWS-only
//! inputs can be stubbed in the local build.

pub mod alarm;
pub mod aws_events;
pub mod digest;
pub mod kms_match;
pub mod misc_checks;
pub mod records;
pub mod rel_checks;
pub mod sealing;
pub mod stream_checks;
pub mod trail;
