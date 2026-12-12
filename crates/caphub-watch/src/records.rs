//! The box records the KMS matcher needs, as plain data.
//!
//! The matcher's view of pb-formats contracts-v0.27 `BoxRecord`s (FORMATS §62): `RecordBody::KmsCall`
//! (with `client_nonce`) and the order `Sent` decision, plus the envelope fields (`boot_id`, `seq`,
//! `at`) and the pseudonymous stream they were read from. Built only through [`KmsCallRec::from_record`]
//! and [`SentRec::from_record`] from the real pb-formats types.

use pb_formats::record::{BoxRecord, Decision, KmsOp, RecordBody};
use std::collections::BTreeMap;

/// One `KmsCall` box record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmsCallRec {
    /// The pseudonymous stream id it was read from.
    pub stream: String,
    pub boot_id: String,
    pub seq: u64,
    /// The record's `at`: AWS-trusted time (FORMATS §47), Unix ms.
    pub at_ms: i64,
    /// The operation as CloudTrail names it (`Sign`, `GenerateMac`, `Decrypt`, ...).
    pub op: String,
    pub key_ref: Option<String>,
    /// Empty when the answer was lost (`MaybeReached`, FORMATS §61.1).
    pub aws_request_id: String,
    /// 32 lowercase hex characters (FORMATS §61.1).
    pub client_nonce: String,
    pub order_request_id: Option<String>,
    pub statement_hash: Option<String>,
    /// CreateKey only: the new key's ARN.
    pub kms_key_arn: Option<String>,
    /// Set when the record's box version was ever switched off (e.g. pinned through watch-config
    /// `record_signers`): the activation period its `at` lies in, [from, until) in S3-visible ms
    /// (until None: that period is still open). It may then explain only a CloudTrail event whose
    /// own (AWS-trusted) time lies in it, by request id or nonce; records of a closed period take
    /// no part in W-KMS-4 (security reviews). Both None: a never-switched-off live version.
    pub valid_from_ms: Option<i64>,
    pub valid_until_ms: Option<i64>,
}

impl KmsCallRec {
    /// Whether a CloudTrail event at `t` (its own AWS time) lies in this record's window.
    pub fn in_life(&self, t: i64) -> bool {
        self.valid_from_ms.is_none_or(|f| f <= t) && self.valid_until_ms.is_none_or(|u| t < u)
    }

    pub fn answered(&self) -> bool {
        !self.aws_request_id.is_empty()
    }

    /// The `KmsCall` in a box record read from `stream`; `None` for any other record kind.
    pub fn from_record(stream: &str, r: &BoxRecord) -> Option<Self> {
        let RecordBody::KmsCall {
            op,
            key_ref,
            aws_request_id,
            order_request_id,
            statement_hash,
            kms_key_arn,
            client_nonce,
        } = &r.body
        else {
            return None;
        };
        Some(Self {
            stream: stream.into(),
            boot_id: r.boot_id.0.clone(),
            seq: r.seq,
            at_ms: r.at,
            op: trail_op(*op).into(),
            key_ref: key_ref.as_ref().map(|k| k.0.clone()),
            aws_request_id: aws_request_id.clone(),
            client_nonce: client_nonce.clone(),
            order_request_id: order_request_id.clone(),
            statement_hash: statement_hash.as_ref().map(|h| h.0.clone()),
            kms_key_arn: kms_key_arn.clone(),
            valid_from_ms: None,
            valid_until_ms: None,
        })
    }
}

/// The CloudTrail `eventName` of a box KMS operation.
pub fn trail_op(op: KmsOp) -> &'static str {
    match op {
        KmsOp::Sign => "Sign",
        KmsOp::GenerateMac => "GenerateMac",
        KmsOp::Decrypt => "Decrypt",
        KmsOp::GenerateDataKey => "GenerateDataKey",
        KmsOp::Encrypt => "Encrypt",
        KmsOp::CreateKey => "CreateKey",
        KmsOp::GetPublicKey => "GetPublicKey",
        KmsOp::GetParametersForImport => "GetParametersForImport",
        KmsOp::ImportKeyMaterial => "ImportKeyMaterial",
        KmsOp::ScheduleKeyDeletion => "ScheduleKeyDeletion",
    }
}

/// An order's `sent` decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentRec {
    pub order_request_id: String,
    pub at_ms: i64,
}

impl SentRec {
    /// The order `sent` decision in a box record; `None` for anything else.
    pub fn from_record(r: &BoxRecord) -> Option<Self> {
        match &r.body {
            RecordBody::OrderDecision {
                request_id,
                decision: Decision::Sent { .. },
                ..
            } => Some(Self {
                order_request_id: request_id.clone(),
                at_ms: r.at,
            }),
            _ => None,
        }
    }
}

/// What a box KMS key controls. This decides the halt scope (ALARMS.md "HALT scope") and whether a
/// nonce-only match agrees on the key (FORMATS §61.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyClass {
    /// An exchange key, owned by one account (`key_ref`).
    Exchange { key_ref: String },
    /// The passphrase key. Its `Decrypt` context names the account (`pb:key_ref`).
    Passphrase,
    /// A tenant's rule-book key.
    RuleBook { tenant: String },
    /// A mode-A rule-book key shared by many tenants (box-config `rulebook_mode_a_kms_arns`). No
    /// tenant can be named from the key, and never from the event's caller-chosen context (a
    /// misuse could name a victim tenant and narrow the halt): its halt covers `All`.
    RuleBookShared,
    /// A box version's sealing key. Its context names the version (`pb:pcr0`).
    Sealing,
}

/// Every box key the watcher knows, by ARN. It comes from KeyRecords and the activated release (the
/// sealing and passphrase key ARNs) and from the rule-book records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyCatalog {
    pub keys: BTreeMap<String, KeyClass>,
}

impl KeyCatalog {
    pub fn class(&self, arn: &str) -> Option<&KeyClass> {
        self.keys.get(arn)
    }

    /// The exchange key ARN for an account, if exactly one is known.
    pub fn exchange_key(&self, key_ref: &str) -> Option<&str> {
        let mut it = self.keys.iter().filter_map(|(arn, c)| match c {
            KeyClass::Exchange { key_ref: k } if k == key_ref => Some(arn.as_str()),
            _ => None,
        });
        let first = it.next()?;
        it.next().is_none().then_some(first)
    }

    pub fn exchange_key_count(&self) -> usize {
        self.keys
            .values()
            .filter(|c| matches!(c, KeyClass::Exchange { .. }))
            .count()
    }
}

#[cfg(test)]
mod from_record_tests {
    use super::*;
    use serde_json::{json, Value};

    fn record(body: Value) -> BoxRecord {
        let v = json!({
            "v": 1, "at": 1_700_000_000_123i64, "box_pcr0": "05".repeat(48),
            "boot_id": "AAAAAAAAAAAAAAAAAAAAAA", "seq": 7, "record_key_id": "aa".repeat(32),
            "tenant": null, "identity": null, "body": body, "sig": ""
        });
        pb_formats::canonical::from_slice_checked(v.to_string().as_bytes()).unwrap()
    }

    // The real contracts-v0.27 KmsCall (with client_nonce) maps field for field.
    #[test]
    fn kms_call_from_real_record() {
        let r = record(json!({
            "kind": "kms_call", "op": "generate_data_key", "key_ref": "bb".repeat(32),
            "aws_request_id": "", "order_request_id": "q1", "statement_hash": null,
            "kms_key_arn": null, "client_nonce": "0123456789abcdef0123456789abcdef"
        }));
        let k = KmsCallRec::from_record("s1", &r).unwrap();
        assert_eq!(
            (
                k.stream.as_str(),
                k.boot_id.as_str(),
                k.seq,
                k.at_ms,
                k.op.as_str()
            ),
            (
                "s1",
                "AAAAAAAAAAAAAAAAAAAAAA",
                7,
                1_700_000_000_123,
                "GenerateDataKey"
            )
        );
        assert_eq!(k.key_ref, Some("bb".repeat(32)));
        assert_eq!(k.client_nonce, "0123456789abcdef0123456789abcdef");
        assert_eq!(k.order_request_id.as_deref(), Some("q1"));
        assert!(!k.answered(), "empty request id: answer lost");
        assert!(SentRec::from_record(&r).is_none());
    }

    #[test]
    fn sent_from_real_record_and_others_ignored() {
        let order = |decision: Value| {
            record(json!({
                "kind": "order_decision", "request_id": "q1", "tenant": "cc".repeat(32),
                "key_ref": "bb".repeat(32), "symbol": "BTC-USD", "rulebook_version": 1,
                "order_hash": "dd".repeat(32), "decision": decision
            }))
        };
        let s = SentRec::from_record(&order(
            json!({"decision": "sent", "exchange_order_id": "x"}),
        ))
        .unwrap();
        assert_eq!(
            (s.order_request_id.as_str(), s.at_ms),
            ("q1", 1_700_000_000_123)
        );
        let refused =
            order(json!({"decision": "refused", "refusal": {"reason": "ledger_unavailable"}}));
        assert!(SentRec::from_record(&refused).is_none());
        assert!(KmsCallRec::from_record("s1", &refused).is_none());
    }

    // Every KmsOp has its CloudTrail name: the snake_case serde name in PascalCase.
    #[test]
    fn trail_op_names_every_op() {
        for op in [
            KmsOp::Sign,
            KmsOp::GenerateMac,
            KmsOp::Decrypt,
            KmsOp::GenerateDataKey,
            KmsOp::Encrypt,
            KmsOp::CreateKey,
            KmsOp::GetPublicKey,
            KmsOp::GetParametersForImport,
            KmsOp::ImportKeyMaterial,
            KmsOp::ScheduleKeyDeletion,
        ] {
            let snake = serde_json::to_value(op)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string();
            let pascal: String = snake
                .split('_')
                .map(|w| w[..1].to_uppercase() + &w[1..])
                .collect();
            assert_eq!(trail_op(op), pascal);
        }
    }
}
