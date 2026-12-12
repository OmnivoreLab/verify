//! CloudTrail events, parsed from the S3 delivery files (`{"Records":[...]}`) or, locally, from
//! aws-gate's trail (same record shape).
//!
//! Parsing is strict about what matching relies on: `eventID`, `eventTime`, `eventSource`,
//! `eventName`, and `requestID` when present. A record missing one of those is reported back, never
//! dropped silently. The caller decides whether that is an alarm.

use serde_json::Value;
use std::collections::BTreeMap;

/// The KMS operations the watcher matches against box records (FORMATS §61.10).
pub const MATCHED_KMS_OPS: [&str; 16] = [
    "Sign",
    "GenerateMac",
    "Decrypt",
    "GenerateDataKey",
    "GenerateDataKeyWithoutPlaintext",
    "GenerateDataKeyPair",
    "GenerateDataKeyPairWithoutPlaintext",
    "Encrypt",
    "ReEncrypt",
    "CreateKey",
    "GetParametersForImport",
    "ImportKeyMaterial",
    "ScheduleKeyDeletion",
    "CancelKeyDeletion",
    "EnableKey",
    "PutKeyPolicy",
];

/// Also matched (FORMATS §61.10). Kept separate so the array above stays a fixed size.
pub const MATCHED_KMS_OPS_MORE: [&str; 2] = ["CreateAlias", "TagResource"];

pub fn is_matched_kms_op(name: &str) -> bool {
    MATCHED_KMS_OPS.contains(&name) || MATCHED_KMS_OPS_MORE.contains(&name)
}

/// FORMATS §71.142 (A): the data-plane operations (use of a key, not management of it). By a
/// non-box principal they are W-KMS-1 only on box-catalog keys; every other matched operation is
/// key management and stays W-KMS-1 on any key in the box account.
pub fn is_data_plane_kms_op(name: &str) -> bool {
    matches!(name, "Sign" | "GenerateMac" | "Decrypt" | "Encrypt")
        || name.starts_with("GenerateDataKey")
        || name.starts_with("ReEncrypt")
}

/// The User-Agent marker the box's KMS client writes (box-aws `USER_AGENT` + `" nonce/<hex>"`).
pub const NONCE_MARKER: &str = "nonce/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrailEvent {
    pub event_id: String,
    pub event_time_ms: i64,
    pub event_source: String,
    pub event_name: String,
    /// AWS's request id. `None` only for events that have none.
    pub request_id: Option<String>,
    pub user_agent: Option<String>,
    /// The ARN of the calling principal (`userIdentity.arn`).
    pub principal_arn: Option<String>,
    pub access_key_id: Option<String>,
    pub account_id: Option<String>,
    /// The KMS key the call acted on: `resources[].ARN` of type `AWS::KMS::Key`, or else
    /// `requestParameters.keyId` when it is an ARN.
    pub key_arn: Option<String>,
    /// Every key the call names (FORMATS §71.142 A): all `resources[]` ARNs of type
    /// `AWS::KMS::Key`, then `requestParameters.keyId`, `sourceKeyId` and `destinationKeyId` as
    /// given (ARN, key id, alias or alias ARN). ReEncrypt names two keys.
    pub key_refs: Vec<String>,
    /// `requestParameters.encryptionContext` (string values only).
    pub encryption_context: BTreeMap<String, String>,
    pub error_code: Option<String>,
    /// For `CreateKey`: the new key's ARN (`responseElements.keyMetadata.arn`, or the resource).
    pub created_key_arn: Option<String>,
    /// For `CreateKey`: SHA-256 of the JCS form of `requestParameters.policy` (FORMATS §71.142 B).
    pub created_policy_jcs_sha256: Option<String>,
    /// For a successful-looking `PutKeyPolicy`: every PCR0 its Allow statements accept under a
    /// `kms:RecipientAttestation:PCR0` condition (FORMATS §71.154 amendment: the narrow that
    /// removes an old PCR0 ends its switch-edge window). None: not a PutKeyPolicy, or no policy.
    pub policy_pcr0s: Option<Vec<String>>,
    /// For `CreateAlias`: `requestParameters.aliasName` and `.targetKeyId` (as given).
    pub alias_name: Option<String>,
    pub alias_target: Option<String>,
    /// For STS `AssumeRole`: `requestParameters.roleArn`.
    pub assumed_role_arn: Option<String>,
    /// The call carried a Nitro `Recipient` (CloudTrail `additionalEventData.recipient` is a non-empty
    /// object): KMS evaluated `kms:RecipientAttestation:*`.
    pub recipient_attested: bool,
    /// S3 data events: `requestParameters.bucketName`, `.key` and `.prefix`.
    pub s3_bucket: Option<String>,
    pub s3_key: Option<String>,
    pub s3_prefix: Option<String>,
}

/// A client nonce from a User-Agent. Exactly one `nonce/` marker followed by exactly 32 lowercase
/// hex characters, ending the token. Anything else is no nonce.
pub fn nonce_from_user_agent(ua: &str) -> Option<String> {
    let mut found = None;
    for token in ua.split_whitespace() {
        if let Some(rest) = token.strip_prefix(NONCE_MARKER) {
            if found.is_some() {
                return None; // two markers: ambiguous
            }
            if rest.len() != 32
                || !rest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return None;
            }
            found = Some(rest.to_string());
        }
    }
    found
}

impl TrailEvent {
    /// The nonce in this event's User-Agent, if any.
    pub fn nonce(&self) -> Option<String> {
        self.user_agent.as_deref().and_then(nonce_from_user_agent)
    }

    pub fn is_kms(&self) -> bool {
        self.event_source == "kms.amazonaws.com"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrailParseError {
    pub index: usize,
    pub event_id: Option<String>,
    pub what: String,
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

/// RFC 3339 (CloudTrail's `eventTime`, e.g. `2026-12-07T10:00:00Z`) → Unix ms.
pub fn parse_time_ms(t: &str) -> Option<i64> {
    let dt = time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()?;
    i64::try_from(dt.unix_timestamp_nanos() / 1_000_000).ok()
}

/// Parse one CloudTrail record.
pub fn parse_event(v: &Value) -> Result<TrailEvent, String> {
    let req = |k: &str| {
        s(v, k)
            .filter(|x| !x.is_empty())
            .ok_or_else(|| format!("{k} missing"))
    };
    let event_id = req("eventID")?;
    let event_time_ms = parse_time_ms(&req("eventTime")?).ok_or("eventTime not RFC 3339")?;
    let event_source = req("eventSource")?;
    let event_name = req("eventName")?;
    let request_id = match v.get("requestID") {
        None | Some(Value::Null) => None,
        Some(Value::String(r)) if !r.is_empty() => Some(r.clone()),
        Some(_) => return Err("requestID not a string".into()),
    };
    let ui = v.get("userIdentity").cloned().unwrap_or(Value::Null);
    let params = v.get("requestParameters").cloned().unwrap_or(Value::Null);
    let resource_key = v.get("resources").and_then(Value::as_array).and_then(|rs| {
        rs.iter()
            .find(|r| r.get("type").and_then(Value::as_str) == Some("AWS::KMS::Key"))
            .and_then(|r| s(r, "ARN"))
    });
    let param_key = s(&params, "keyId").filter(|k| k.starts_with("arn:"));
    let mut key_refs: Vec<String> = v
        .get("resources")
        .and_then(Value::as_array)
        .map(|rs| {
            rs.iter()
                .filter(|r| r.get("type").and_then(Value::as_str) == Some("AWS::KMS::Key"))
                .filter_map(|r| s(r, "ARN"))
                .collect()
        })
        .unwrap_or_default();
    key_refs.extend(
        ["keyId", "sourceKeyId", "destinationKeyId"]
            .iter()
            .filter_map(|f| s(&params, f)),
    );
    let encryption_context = params
        .get("encryptionContext")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let created_key_arn = if event_name == "CreateKey" {
        v.get("responseElements")
            .and_then(|r| r.get("keyMetadata"))
            .and_then(|m| s(m, "arn"))
            .or_else(|| resource_key.clone())
    } else {
        None
    };
    let created_policy_jcs_sha256 = if event_name == "CreateKey" {
        s(&params, "policy").and_then(|p| crate::sealing::policy_jcs_sha256(&p))
    } else {
        None
    };
    let policy_pcr0s = if event_name == "PutKeyPolicy" {
        s(&params, "policy").and_then(|p| allowed_pcr0s(&p))
    } else {
        None
    };
    Ok(TrailEvent {
        event_id,
        event_time_ms,
        event_source,
        event_name,
        request_id,
        user_agent: s(v, "userAgent"),
        principal_arn: s(&ui, "arn"),
        access_key_id: s(&ui, "accessKeyId"),
        account_id: s(&ui, "accountId").or_else(|| s(v, "recipientAccountId")),
        key_arn: resource_key.or(param_key),
        key_refs,
        encryption_context,
        error_code: s(v, "errorCode"),
        created_policy_jcs_sha256,
        policy_pcr0s,
        alias_name: s(&params, "aliasName"),
        alias_target: s(&params, "targetKeyId"),
        created_key_arn,
        assumed_role_arn: s(&params, "roleArn"),
        s3_bucket: s(&params, "bucketName"),
        s3_key: s(&params, "key"),
        s3_prefix: s(&params, "prefix"),
        recipient_attested: v
            .get("additionalEventData")
            .and_then(|a| a.get("recipient"))
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty()),
    })
}

/// The PCR0 values a key policy accepts: those its Allow statements name under a positive
/// `…RecipientAttestation:PCR0` condition (an operator without "Not": `StringEquals`,
/// `StringEqualsIgnoreCase`, `StringLike`, …; string or list), less those a Deny statement names
/// the same way; lowercased and sorted. Negated operators are not read, so a removal expressed
/// only through one is missed: the window then ends on the other bounds (never later). None:
/// unparsable, or no PCR0 condition anywhere (not a box-key policy). Some(empty): a box-key
/// policy that accepts no PCR0 (it removes every one).
fn allowed_pcr0s(policy: &str) -> Option<Vec<String>> {
    let Ok(doc) = serde_json::from_str::<Value>(policy) else {
        return None;
    };
    let stmts = match doc.get("Statement") {
        Some(Value::Array(a)) => a.clone(),
        Some(o @ Value::Object(_)) => vec![o.clone()],
        _ => vec![],
    };
    let named = |effect: &str| {
        let mut out = std::collections::BTreeSet::new();
        for st in stmts
            .iter()
            .filter(|st| s(st, "Effect").as_deref() == Some(effect))
        {
            let Some(Value::Object(ops)) = st.get("Condition") else {
                continue;
            };
            for (op, cond) in ops {
                let Some(cond) = cond.as_object().filter(|_| !op.contains("Not")) else {
                    continue;
                };
                for (k, v) in cond {
                    if !k
                        .to_ascii_lowercase()
                        .ends_with("recipientattestation:pcr0")
                    {
                        continue;
                    }
                    match v {
                        Value::String(p) => {
                            out.insert(p.to_ascii_lowercase());
                        }
                        Value::Array(ps) => out.extend(
                            ps.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_ascii_lowercase),
                        ),
                        _ => {}
                    }
                }
            }
        }
        out
    };
    // A policy that mentions a PCR0 condition anywhere is a box-key policy, even when nothing is
    // left accepted (security review: an all-Deny or negated-only policy is a narrowing).
    if !policy
        .to_ascii_lowercase()
        .contains("recipientattestation:pcr0")
    {
        return None;
    }
    let denied = named("Deny");
    Some(
        named("Allow")
            .into_iter()
            .filter(|p| !denied.contains(p))
            .collect(),
    )
}

/// Parse a delivery file body (`{"Records":[...]}`). Good events, and the records that failed.
pub fn parse_records(doc: &Value) -> Result<(Vec<TrailEvent>, Vec<TrailParseError>), String> {
    let recs = doc
        .get("Records")
        .and_then(Value::as_array)
        .ok_or("Records missing")?;
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for (index, r) in recs.iter().enumerate() {
        match parse_event(r) {
            Ok(e) => ok.push(e),
            Err(what) => bad.push(TrailParseError {
                index,
                event_id: s(r, "eventID"),
                what,
            }),
        }
    }
    Ok((ok, bad))
}

/// CloudTrail may deliver an event more than once. Keep one per `eventID`, and report ids whose
/// copies differ (a different event under a reused id must never be hidden).
///
/// Every DISTINCT copy of a conflicting id is kept and judged (security review: keeping the first
/// would let a planted harmless copy hide the real event); [`conflict_alarms`] reports the ids.
pub fn dedupe(events: Vec<TrailEvent>) -> (Vec<TrailEvent>, Vec<String>) {
    let mut by_id: BTreeMap<String, Vec<TrailEvent>> = BTreeMap::new();
    let mut conflicting = Vec::new();
    for e in events {
        let copies = by_id.entry(e.event_id.clone()).or_default();
        if copies.contains(&e) {
            continue;
        }
        if !copies.is_empty() && !conflicting.contains(&e.event_id) {
            conflicting.push(e.event_id.clone());
        }
        copies.push(e);
    }
    let mut out: Vec<_> = by_id.into_values().flatten().collect();
    out.sort_by(|a, b| (a.event_time_ms, &a.event_id).cmp(&(b.event_time_ms, &b.event_id)));
    (out, conflicting)
}

/// W-AWS-9 for event ids delivered with differing contents: the trail's integrity is in doubt.
pub fn conflict_alarms(conflicting: &[String]) -> Vec<crate::alarm::Alarm> {
    conflicting
        .iter()
        .map(|id| crate::alarm::Alarm {
            id: crate::alarm::AlarmId::Aws9,
            subject: format!("event {id}"),
            detail: "CloudTrail delivered differing copies of this event id; every copy is judged"
                .into(),
            halt: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// FORMATS §71.154 amendment: the PCR0s a PutKeyPolicy's Allow statements accept.
    #[test]
    fn allowed_pcr0s_reads_positive_allow_less_deny() {
        let policy = json!({"Statement": [
            {"Effect": "Allow", "Condition": {"StringEqualsIgnoreCase": {
                "kms:RecipientAttestation:PCR0": ["BB", "aa"]}}},
            {"Effect": "Allow", "Condition": {"StringEquals": {
                "kms:RecipientAttestation:PCR0": "cc"}}},
            {"Effect": "Allow", "Condition": {"StringNotEquals": {
                "kms:RecipientAttestation:PCR0": "dd"}}},
            {"Effect": "Deny", "Condition": {"StringEquals": {
                "kms:RecipientAttestation:PCR0": "cc"}}},
            {"Effect": "Deny", "Condition": {"StringEquals": {
                "kms:RecipientAttestation:PCR0": "00"}}},
            {"Effect": "Allow", "Action": "kms:DescribeKey"}
        ]})
        .to_string();
        // A negated Allow is not read; a Deny removes what it names.
        assert_eq!(allowed_pcr0s(&policy).unwrap(), ["aa", "bb"]);
        assert_eq!(allowed_pcr0s("not json"), None);
        // No PCR0 condition: not a box-key policy. Deny-all or negated-only: accepts none.
        let plain = json!({"Statement": [{"Effect": "Allow", "Action": "kms:*"}]}).to_string();
        assert_eq!(allowed_pcr0s(&plain), None);
        let none = json!({"Statement": [
            {"Effect": "Allow", "Condition": {"StringEquals": {"kms:RecipientAttestation:PCR0": "aa"}}},
            {"Effect": "Deny", "Condition": {"StringEquals": {"kms:RecipientAttestation:PCR0": "aa"}}}
        ]}).to_string();
        assert_eq!(allowed_pcr0s(&none), Some(vec![]));
        let negated = json!({"Statement": [{"Effect": "Deny", "Condition": {"StringNotEquals": {
            "kms:RecipientAttestation:PCR0": "bb"}}}]})
        .to_string();
        assert_eq!(allowed_pcr0s(&negated), Some(vec![]));
        let v = json!({"eventVersion": "1.11", "eventID": "e", "eventTime": "2026-12-11T04:00:00Z",
            "eventSource": "kms.amazonaws.com", "eventName": "PutKeyPolicy",
            "requestParameters": {"policy": policy}});
        assert_eq!(
            parse_event(&v).unwrap().policy_pcr0s,
            Some(vec!["aa".into(), "bb".into()])
        );
    }

    const N: &str = "0123456789abcdef0123456789abcdef";

    fn kms_event() -> Value {
        json!({
            "eventVersion": "1.08",
            "userIdentity": {"type": "AssumedRole", "accountId": "111122223333",
                "arn": "arn:aws:sts::111122223333:assumed-role/pb-box/s1", "accessKeyId": "ASIAX"},
            "eventTime": "2026-12-07T10:00:00Z",
            "eventSource": "kms.amazonaws.com",
            "eventName": "Sign",
            "userAgent": format!("caphub-box-aws/0.1 nonce/{N}"),
            "requestParameters": {"keyId": "alias/x", "encryptionContext": {"pb:key_ref": "kr1", "n": 1}},
            "requestID": "rid-1",
            "eventID": "ev-1",
            "resources": [{"accountId": "111122223333", "type": "AWS::KMS::Key", "ARN": "arn:aws:kms:eu-central-1:111122223333:key/k1"}]
        })
    }

    #[test]
    fn parses_kms_event() {
        let e = parse_event(&kms_event()).unwrap();
        assert_eq!(e.event_time_ms, 1_796_637_600_000);
        assert_eq!(
            e.key_arn.as_deref(),
            Some("arn:aws:kms:eu-central-1:111122223333:key/k1")
        );
        assert_eq!(e.nonce().as_deref(), Some(N));
        assert_eq!(
            e.encryption_context.get("pb:key_ref").map(String::as_str),
            Some("kr1")
        );
        assert!(
            !e.encryption_context.contains_key("n"),
            "non-string context values ignored"
        );
        assert!(e.is_kms() && is_matched_kms_op(&e.event_name));
        assert!(!is_matched_kms_op("DescribeKey") && is_matched_kms_op("TagResource"));
    }

    #[test]
    fn required_fields() {
        for k in ["eventID", "eventTime", "eventSource", "eventName"] {
            let mut v = kms_event();
            v.as_object_mut().unwrap().remove(k);
            assert!(parse_event(&v).is_err(), "{k}");
        }
        let mut v = kms_event();
        v["eventTime"] = json!("yesterday");
        assert!(parse_event(&v).is_err());
        v = kms_event();
        v["requestID"] = json!(5);
        assert!(parse_event(&v).is_err());
        let doc = json!({"Records": [kms_event(), {"eventID": "bad"}]});
        let (ok, bad) = parse_records(&doc).unwrap();
        assert_eq!(
            (ok.len(), bad.len(), bad[0].event_id.as_deref()),
            (1, 1, Some("bad"))
        );
    }

    #[test]
    fn nonce_parsing() {
        assert_eq!(
            nonce_from_user_agent(&format!("x/1 nonce/{N}")).as_deref(),
            Some(N)
        );
        for bad in [
            format!("x nonce/{}", N.to_uppercase()),
            format!("x nonce/{N}0"),
            format!("x nonce/{}", &N[1..]),
            format!("nonce/{N} nonce/{N}"),
            format!("x nonce/{N}, extra"),
            "no marker".to_string(),
        ] {
            assert_eq!(nonce_from_user_agent(&bad), None, "{bad}");
        }
    }

    #[test]
    fn dedupe_by_event_id() {
        let a = parse_event(&kms_event()).unwrap();
        let mut b = a.clone();
        let (out, conflicting) = dedupe(vec![a.clone(), a.clone()]);
        assert_eq!((out.len(), conflicting.len()), (1, 0));
        b.request_id = Some("other".into());
        let (out, conflicting) = dedupe(vec![a.clone(), b.clone(), a.clone()]);
        assert_eq!(conflicting, ["ev-1"]);
        // Security review: both distinct copies are kept and judged, and W-AWS-9 reports the id.
        assert_eq!(out.len(), 2);
        assert!(out.contains(&a) && out.contains(&b));
        let al = conflict_alarms(&conflicting);
        assert_eq!((al.len(), al[0].id), (1, crate::alarm::AlarmId::Aws9));
    }

    /// §71.142: CreateKey carries its policy's JCS hash; CreateAlias its name and target; a
    /// ReEncrypt names both keys.
    #[test]
    fn parses_create_key_policy_hash_alias_fields_and_both_reencrypt_keys() {
        let mut v = kms_event();
        v["eventName"] = json!("CreateKey");
        v["requestParameters"] = json!({"policy": "{\"b\": 1, \"a\": [2]}"});
        v["responseElements"] = json!({"keyMetadata": {"arn": "arn:aws:kms:r:1:key/k9"}});
        let e = parse_event(&v).unwrap();
        assert_eq!(
            e.created_policy_jcs_sha256,
            crate::sealing::policy_jcs_sha256(r#"{"a":[2],"b":1}"#)
        );
        assert!(e.created_policy_jcs_sha256.is_some());
        v["eventName"] = json!("CreateAlias");
        v["requestParameters"] = json!({"aliasName": "alias/pb/sealing/x", "targetKeyId": "k9"});
        let e = parse_event(&v).unwrap();
        assert_eq!(e.created_policy_jcs_sha256, None);
        assert_eq!(e.alias_name.as_deref(), Some("alias/pb/sealing/x"));
        assert_eq!(e.alias_target.as_deref(), Some("k9"));
        v["eventName"] = json!("ReEncrypt");
        v["resources"] = json!([]);
        v["requestParameters"] = json!({"sourceKeyId": "arn:aws:kms:r:1:key/a",
            "destinationKeyId": "alias/b"});
        let e = parse_event(&v).unwrap();
        assert_eq!(e.key_refs, ["arn:aws:kms:r:1:key/a", "alias/b"]);
    }
}
