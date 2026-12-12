//! Sealing keys (FORMATS §71.32/§71.35/§71.119), from CloudTrail: each activated box version's
//! sealing key is resolved from the activation-era `CreateAlias alias/pb/sealing/<pcr0>` and the
//! `CreateKey` it targets, both by the key-admin role in the signing account and region (the key
//! denies alias and policy changes afterwards, so the pair is final). Cross-account `DescribeKey`
//! is impossible by the keys' own policy. Then W-AWS-15: control changes on a resolved sealing key.
//!
//! Pure: the I/O layer supplies raw CloudTrail records (`Records[]` entries) ONLY from log files a
//! digest with a valid signature vouches for, plus the release log's view of which versions are
//! live. No principal is exempt (deployer, admin, root).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::alarm::{Alarm, AlarmId, HaltScope};

/// Where sealing keys may legitimately come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealingConfig {
    /// The signing account (box-config `aws.account_id`).
    pub account: String,
    pub region: String,
    /// The key-admin role (box-config `aws.key_admin_role_arn`).
    pub key_admin_role_arn: String,
    /// FORMATS §71.142 (B), staging only: sealing keys made outside key-admin (by the SSO admin
    /// through CloudFormation), accepted because their policy grants no one PutKeyPolicy. Pinned
    /// in watch-config by key id and the SHA-256 of the JCS form of the key policy.
    pub pins: Vec<SealingPin>,
}

/// One watch-config `sealing_key_pins` entry (FORMATS §71.142 B).
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealingPin {
    /// The box version the key seals (96 lowercase hex).
    pub pcr0: String,
    /// The KMS key id (UUID or `mrk-…`), not an ARN.
    pub key_id: String,
    /// SHA-256 (64 lowercase hex) of the JCS form of the key's policy document.
    pub policy_jcs_sha256: String,
}

impl SealingPin {
    /// Shape check: 96-hex PCR0, a lowercase key id (no ARN or alias: CloudTrail key ARNs carry
    /// it lowercase, and a mis-cased pin would never match), a 64-hex hash.
    pub fn check(&self) -> Result<(), String> {
        let hex = |s: &str, n: usize| {
            s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        // No multi-Region key: a replica in another Region would carry the same id.
        let id_ok = !self.key_id.is_empty()
            && !self.key_id.starts_with("mrk-")
            && self.key_id.len() <= 64
            && self
                .key_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if hex(&self.pcr0, 96) && id_ok && hex(&self.policy_jcs_sha256, 64) {
            Ok(())
        } else {
            Err(format!(
                "sealing_key_pins: bad entry for pcr0 {} (96-hex pcr0, key id, 64-hex policy_jcs_sha256)",
                self.pcr0
            ))
        }
    }
}

/// SHA-256 (hex) of the JCS form of a key policy document given as a JSON string (a CloudTrail
/// `requestParameters.policy`); None when it is not JSON or cannot be canonicalised.
pub fn policy_jcs_sha256(policy: &str) -> Option<String> {
    let v: Value = serde_json::from_str(policy).ok()?;
    pb_formats::canonical::canonical_hash(&v).ok().map(|h| h.0)
}

/// The outcome of resolution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolved {
    /// Sealing key ARN → the PCR0 it seals.
    pub keys: BTreeMap<String, String>,
    pub alarms: Vec<Alarm>,
    /// Versions whose sealing key could not be resolved (their KMS checks are partial).
    pub unresolved: BTreeMap<String, String>,
}

const ALIAS_PREFIX: &str = "alias/pb/sealing/";

fn s<'a>(v: &'a Value, path: &str) -> Option<&'a str> {
    v.pointer(path).and_then(Value::as_str)
}

/// The principal is the key-admin role (or a session of it) in the signing account and region.
fn by_key_admin(cfg: &SealingConfig, r: &Value) -> bool {
    let arn = s(r, "/userIdentity/arn").unwrap_or("");
    let role_name = cfg
        .key_admin_role_arn
        .rsplit_once(":role/")
        .map(|(_, n)| n)
        .unwrap_or("");
    let session = format!("arn:aws:sts::{}:assumed-role/{role_name}/", cfg.account);
    let principal =
        !role_name.is_empty() && (arn == cfg.key_admin_role_arn || arn.starts_with(&session));
    let account = s(r, "/recipientAccountId").or_else(|| s(r, "/userIdentity/accountId"));
    principal
        && account == Some(cfg.account.as_str())
        && s(r, "/awsRegion") == Some(cfg.region.as_str())
}

fn kms(r: &Value, name: &str) -> bool {
    s(r, "/eventSource") == Some("kms.amazonaws.com") && s(r, "/eventName") == Some(name)
}

fn failed(r: &Value) -> bool {
    r.get("errorCode").is_some_and(|e| !e.is_null())
}

fn event_id(r: &Value) -> String {
    s(r, "/eventID").unwrap_or("?").to_string()
}

fn halt(id: AlarmId, r: &Value, detail: String, pcr0: &str) -> Alarm {
    Alarm {
        id,
        subject: format!("event {}", event_id(r)),
        detail,
        halt: Some(HaltScope::BoxVersion(pcr0.to_string())),
    }
}

/// The key id a KMS record acts on: the last path segment of an ARN, or the id itself.
fn key_id(v: &str) -> &str {
    v.rsplit_once(":key/").map(|(_, id)| id).unwrap_or(v)
}

/// Resolves the sealing key of each PCR0 in `wanted` from `records` (verified files only).
pub fn resolve(records: &[Value], wanted: &BTreeSet<String>, cfg: &SealingConfig) -> Resolved {
    let mut out = Resolved::default();
    // CreateKey results by key id (successful, by key-admin).
    let mut created: BTreeMap<String, String> = BTreeMap::new();
    for r in records
        .iter()
        .filter(|r| kms(r, "CreateKey") && !failed(r) && by_key_admin(cfg, r))
    {
        if let (Some(id), Some(arn)) = (
            s(r, "/responseElements/keyMetadata/keyId"),
            s(r, "/responseElements/keyMetadata/arn"),
        ) {
            created.insert(id.to_string(), arn.to_string());
        }
    }
    // §71.142 (B): a pinned key's CreateKey in the verified trail must carry the pinned policy
    // (JCS SHA-256); anything else (other policy, none, not JSON) HALTs its version. The pin, not
    // the creator, makes it a sealing key.
    let pin_of_pcr0 = |p: &str| cfg.pins.iter().find(|x| x.pcr0 == p);
    for r in records.iter().filter(|r| kms(r, "CreateKey") && !failed(r)) {
        let Some(id) = s(r, "/responseElements/keyMetadata/keyId") else {
            continue;
        };
        for pin in cfg.pins.iter().filter(|p| p.key_id == id) {
            let got = s(r, "/requestParameters/policy").and_then(policy_jcs_sha256);
            if got.as_deref() != Some(pin.policy_jcs_sha256.as_str()) {
                out.alarms.push(halt(
                    AlarmId::Aws15,
                    r,
                    format!(
                        "the pinned sealing key {id} of {} was created with a policy whose JCS SHA-256 is {} (pinned {})",
                        pin.pcr0,
                        got.as_deref().unwrap_or("(none or not JSON)"),
                        pin.policy_jcs_sha256
                    ),
                    &pin.pcr0,
                ));
            }
        }
    }
    // A successful CreateAlias of a pinned PCR0's sealing alias that targets the pinned key.
    let pinned_alias = |pcr0: &str, r: &Value| {
        !failed(r)
            && pin_of_pcr0(pcr0).is_some_and(|p| {
                s(r, "/requestParameters/targetKeyId").is_some_and(|t| key_id(t) == p.key_id)
            })
    };
    let pinned_alarm = |pcr0: &str, r: &Value| {
        Alarm {
        id: AlarmId::Aws3,
        subject: format!("event {}", event_id(r)),
        detail: format!(
            "sealing alias of {pcr0} by a non-key-admin principal, to its pinned key (FORMATS §71.142, staging)"
        ),
        halt: None,
    }
    };
    // Sealing CreateAlias attempts by PCR0, in time order.
    let mut aliases: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for r in records.iter().filter(|r| kms(r, "CreateAlias")) {
        if let Some(p) =
            s(r, "/requestParameters/aliasName").and_then(|a| a.strip_prefix(ALIAS_PREFIX))
        {
            aliases.entry(p.to_string()).or_default().push(r);
        }
    }
    for v in aliases.values_mut() {
        v.sort_by(|a, b| s(a, "/eventTime").cmp(&s(b, "/eventTime")));
    }
    // §71.119 amendment: a FAILED key-admin CreateAlias with AlreadyExists also checks the
    // alias's current target. Aliases cannot be changed after creation, so that is the target of
    // the first successful CreateAlias in the verified trail. If it is not a key that key-admin
    // created, or no such CreateAlias was read (the target cannot be shown to be key-admin's),
    // HALT the version.
    let already_exists_halt = |pcr0: &str, r: &Value, tries: &[&Value]| -> Option<Alarm> {
        if s(r, "/errorCode") != Some("AlreadyExistsException") {
            return None;
        }
        let ok = tries
            .iter()
            .find(|t| !failed(t))
            .filter(|t| by_key_admin(cfg, t))
            .and_then(|t| s(t, "/requestParameters/targetKeyId"))
            .is_some_and(|target| created.contains_key(key_id(target)));
        (!ok).then(|| {
            halt(
                AlarmId::Aws3,
                r,
                format!(
                    "the sealing alias of {pcr0} already exists, pointing at a key key-admin did not create (or one not in the verified trail)"
                ),
                pcr0,
            )
        })
    };
    // A sealing alias taken by anyone else before (or without) an activation is a squat: HALT
    // that version whether or not the log has activated it yet.
    for (pcr0, tries) in aliases.iter().filter(|(p, _)| !wanted.contains(*p)) {
        for r in tries.iter() {
            if !by_key_admin(cfg, r) && pinned_alias(pcr0, r) {
                out.alarms.push(pinned_alarm(pcr0, r));
            } else if !by_key_admin(cfg, r) {
                out.alarms.push(halt(
                    AlarmId::Aws3,
                    r,
                    format!(
                        "sealing alias of {pcr0} by a non-key-admin principal (or account/region), before any activation"
                    ),
                    pcr0,
                ));
            } else if failed(r) {
                out.alarms.extend(already_exists_halt(pcr0, r, tries));
            }
        }
    }
    for pcr0 in wanted {
        let tries = aliases.get(pcr0).map(Vec::as_slice).unwrap_or(&[]);
        let mut first_ok: Option<&Value> = None;
        for r in tries {
            if !by_key_admin(cfg, r) && pinned_alias(pcr0, r) {
                out.alarms.push(pinned_alarm(pcr0, r));
                if first_ok.is_none() {
                    first_ok = Some(r);
                } else {
                    out.alarms.push(halt(
                        AlarmId::Aws3,
                        r,
                        format!("a second CreateAlias for the sealing alias of {pcr0}"),
                        pcr0,
                    ));
                }
            } else if !by_key_admin(cfg, r) {
                out.alarms.push(halt(
                    AlarmId::Aws3,
                    r,
                    format!(
                        "sealing alias of {pcr0} by a non-key-admin principal (or account/region)"
                    ),
                    pcr0,
                ));
            } else if failed(r) {
                // A failed attempt (e.g. AlreadyExists) still alarms, without resolving anything.
                out.alarms.push(Alarm {
                    id: AlarmId::Aws3,
                    subject: format!("event {}", event_id(r)),
                    detail: format!("a failed CreateAlias for the sealing alias of {pcr0}"),
                    halt: None,
                });
                out.alarms.extend(already_exists_halt(pcr0, r, tries));
            } else if first_ok.is_none() {
                first_ok = Some(r);
            } else {
                out.alarms.push(halt(
                    AlarmId::Aws3,
                    r,
                    format!("a second CreateAlias for the sealing alias of {pcr0}"),
                    pcr0,
                ));
            }
        }
        // §71.142 (B): a pinned version's sealing key IS its pin (whether or not the alias event
        // is in the verified trail). An alias in the trail that names another key HALTs it.
        if let Some(pin) = pin_of_pcr0(pcr0) {
            if let Some(r) = first_ok.filter(|r| {
                s(r, "/requestParameters/targetKeyId").is_some_and(|t| key_id(t) != pin.key_id)
            }) {
                out.alarms.push(halt(
                    AlarmId::Aws3,
                    r,
                    format!(
                        "the sealing alias of {pcr0} targets a key other than its pinned key {}",
                        pin.key_id
                    ),
                    pcr0,
                ));
            }
            out.keys.insert(
                format!(
                    "arn:aws:kms:{}:{}:key/{}",
                    cfg.region, cfg.account, pin.key_id
                ),
                pcr0.clone(),
            );
            continue;
        }
        match first_ok.and_then(|r| s(r, "/requestParameters/targetKeyId")) {
            None => {
                out.unresolved.insert(
                    pcr0.clone(),
                    "no CreateAlias by key-admin in the verified trail".into(),
                );
            }
            Some(target) => match created.get(key_id(target)) {
                Some(arn) => {
                    out.keys.insert(arn.clone(), pcr0.clone());
                }
                None => {
                    out.unresolved.insert(
                        pcr0.clone(),
                        "the alias's key has no CreateKey by key-admin in the verified trail"
                            .into(),
                    );
                }
            },
        }
    }
    out
}

/// W-AWS-15 on `records` (verified files): control changes on a resolved sealing key. `live` holds
/// the PCR0s the release log still allows (activated and not switched off).
pub fn control_changes(
    records: &[Value],
    sealing: &BTreeMap<String, String>,
    live: &BTreeSet<String>,
    cfg: &SealingConfig,
) -> Vec<Alarm> {
    let by_id: BTreeMap<&str, &str> = sealing
        .iter()
        .map(|(arn, pcr0)| (key_id(arn), pcr0.as_str()))
        .collect();
    let mut out = Vec::new();
    for r in records
        .iter()
        .filter(|r| s(r, "/eventSource") == Some("kms.amazonaws.com"))
    {
        let target = s(r, "/requestParameters/keyId").or_else(|| {
            r.get("resources")
                .and_then(Value::as_array)
                .and_then(|rs| rs.iter().find_map(|x| s(x, "/ARN")))
        });
        let Some(pcr0) = target.and_then(|t| by_id.get(key_id(t)).copied()) else {
            continue;
        };
        let name = s(r, "/eventName").unwrap_or("");
        let is_live = live.contains(pcr0);
        let tried = if failed(r) { " (denied attempt)" } else { "" };
        let detail = |what: &str| format!("{what} on the sealing key of {pcr0}{tried}");
        let plain = |d: String| Alarm {
            id: AlarmId::Aws15,
            subject: format!("event {}", event_id(r)),
            detail: d,
            halt: None,
        };
        match name {
            "CreateGrant"
            | "PutKeyPolicy"
            | "RetireGrant"
            | "RevokeGrant"
            | "ReplicateKey"
            | "UpdatePrimaryRegion" => out.push(halt(AlarmId::Aws15, r, detail(name), pcr0)),
            "ScheduleKeyDeletion" => {
                if by_key_admin(cfg, r) && !is_live {
                    out.push(plain(detail(
                        "ScheduleKeyDeletion by key-admin of a switched-off version",
                    )));
                } else {
                    out.push(halt(AlarmId::Aws15, r, detail(name), pcr0));
                }
            }
            "DisableKey" | "CancelKeyDeletion" => {
                if is_live {
                    out.push(halt(AlarmId::Aws15, r, detail(name), pcr0));
                } else {
                    out.push(plain(detail(name)));
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ACCT: &str = "111122223333";
    const REGION: &str = "eu-central-1";
    const ADMIN: &str = "arn:aws:iam::111122223333:role/example-key-admin";
    const P1: &str = "aaaa";
    const P2: &str = "bbbb";

    fn cfg() -> SealingConfig {
        SealingConfig {
            account: ACCT.into(),
            region: REGION.into(),
            key_admin_role_arn: ADMIN.into(),
            pins: vec![],
        }
    }

    fn admin_session() -> &'static str {
        "arn:aws:sts::111122223333:assumed-role/example-key-admin/ceremony"
    }

    fn ev(id: &str, name: &str, who: &str, t: &str) -> Value {
        json!({"eventID": id, "eventTime": t, "eventSource": "kms.amazonaws.com", "eventName": name,
               "awsRegion": REGION, "recipientAccountId": ACCT, "userIdentity": {"arn": who}})
    }

    fn create_key(id: &str, key: &str, who: &str) -> Value {
        let mut e = ev(id, "CreateKey", who, "2026-12-09T08:00:00Z");
        e["responseElements"] = json!({"keyMetadata": {"keyId": key,
            "arn": format!("arn:aws:kms:{REGION}:{ACCT}:key/{key}")}});
        e
    }

    fn alias(id: &str, pcr0: &str, key: &str, who: &str, t: &str) -> Value {
        let mut e = ev(id, "CreateAlias", who, t);
        e["requestParameters"] =
            json!({"aliasName": format!("alias/pb/sealing/{pcr0}"), "targetKeyId": key});
        e
    }

    fn arn(key: &str) -> String {
        format!("arn:aws:kms:{REGION}:{ACCT}:key/{key}")
    }

    fn wanted(p: &[&str]) -> BTreeSet<String> {
        p.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn resolves_from_key_admin_create_alias_and_create_key() {
        let recs = vec![
            create_key("k", "k1", admin_session()),
            alias("a", P1, "k1", admin_session(), "2026-12-09T08:01:00Z"),
        ];
        let r = resolve(&recs, &wanted(&[P1]), &cfg());
        assert_eq!(r.keys.get(&arn("k1")).map(String::as_str), Some(P1));
        assert!(r.alarms.is_empty() && r.unresolved.is_empty(), "{r:?}");
    }

    #[test]
    fn a_sealing_alias_by_anyone_else_halts_and_resolves_nothing() {
        let other = "arn:aws:sts::111122223333:assumed-role/example-deployer/ci";
        let recs = vec![
            create_key("k", "k1", other),
            alias("a", P1, "k1", other, "2026-12-09T08:01:00Z"),
        ];
        let r = resolve(&recs, &wanted(&[P1]), &cfg());
        assert!(r.keys.is_empty());
        assert!(r.unresolved.contains_key(P1));
        assert_eq!(r.alarms.len(), 1);
        assert_eq!(r.alarms[0].id, AlarmId::Aws3);
        assert_eq!(r.alarms[0].halt, Some(HaltScope::BoxVersion(P1.into())));
        // Wrong account or region, even by the key-admin role's name, is not key-admin.
        let mut wrong = alias("b", P1, "k1", admin_session(), "2026-12-09T08:01:00Z");
        wrong["awsRegion"] = json!("us-east-1");
        let r = resolve(
            &[create_key("k", "k1", admin_session()), wrong],
            &wanted(&[P1]),
            &cfg(),
        );
        assert!(r.keys.is_empty() && r.alarms[0].halt.is_some());
    }

    /// §71.119 amendment: a failed key-admin CreateAlias with AlreadyExists HALTs unless the
    /// alias's target is a key key-admin created (that case is the negative half of
    /// `a_second_create_alias_halts_and_the_first_success_resolves`).
    #[test]
    fn already_exists_halts_unless_the_alias_points_at_key_admins_key() {
        let exists = |id: &str, t: &str| {
            let mut f = alias(id, P1, "k1", admin_session(), t);
            f["errorCode"] = json!("AlreadyExistsException");
            f
        };
        let halts = |r: &Resolved| r.alarms.iter().filter(|a| a.halt.is_some()).count();
        // The existing alias targets k9, a key key-admin never created.
        let recs = vec![
            create_key("k", "k1", admin_session()),
            alias("a", P1, "k9", admin_session(), "2026-12-09T08:01:00Z"),
            exists("f", "2026-12-09T08:02:00Z"),
        ];
        let r = resolve(&recs, &wanted(&[P1]), &cfg());
        assert_eq!(halts(&r), 1, "{:?}", r.alarms);
        // No successful CreateAlias in the verified trail: the target cannot be shown to be
        // key-admin's, so HALT; for a version not activated yet as well.
        for w in [wanted(&[P1]), wanted(&[])] {
            let r = resolve(
                &[
                    create_key("k", "k1", admin_session()),
                    exists("f", "2026-12-09T08:02:00Z"),
                ],
                &w,
                &cfg(),
            );
            assert_eq!(halts(&r), 1, "{:?}", r.alarms);
        }
        // Another failure (e.g. AccessDenied) only alarms.
        let mut denied = alias("d", P1, "k1", admin_session(), "2026-12-09T08:02:00Z");
        denied["errorCode"] = json!("AccessDeniedException");
        let r = resolve(&[denied], &wanted(&[P1]), &cfg());
        assert_eq!(halts(&r), 0, "{:?}", r.alarms);
        assert_eq!(r.alarms.len(), 1);
    }

    /// A squat: a sealing alias for a version the log has not activated (yet), by anyone but
    /// key-admin, HALTs that version; key-admin's own pre-activation alias does not alarm.
    #[test]
    fn a_squatted_alias_before_activation_halts() {
        let other = "arn:aws:sts::111122223333:assumed-role/example-deployer/ci";
        let recs = vec![
            alias("s", P1, "kx", other, "2026-11-01T08:00:00Z"),
            alias("ok", P1, "k1", admin_session(), "2026-11-01T09:00:00Z"),
        ];
        let r = resolve(&recs, &wanted(&[]), &cfg());
        assert_eq!(r.alarms.len(), 1, "{:?}", r.alarms);
        assert_eq!(r.alarms[0].subject, "event s");
        assert_eq!(r.alarms[0].halt, Some(HaltScope::BoxVersion(P1.into())));
    }

    #[test]
    fn a_second_create_alias_halts_and_the_first_success_resolves() {
        let mut failed = alias("f", P1, "k2", admin_session(), "2026-12-09T08:02:00Z");
        failed["errorCode"] = json!("AlreadyExistsException");
        let recs = vec![
            create_key("k", "k1", admin_session()),
            create_key("k2", "k2", admin_session()),
            alias("a", P1, "k1", admin_session(), "2026-12-09T08:01:00Z"),
            failed,
            alias("b", P1, "k2", admin_session(), "2026-12-09T08:03:00Z"),
        ];
        let r = resolve(&recs, &wanted(&[P1]), &cfg());
        assert_eq!(r.keys.get(&arn("k1")).map(String::as_str), Some(P1));
        assert!(!r.keys.contains_key(&arn("k2")));
        // The failed attempt alarms (no halt); the second success halts the version.
        assert!(r
            .alarms
            .iter()
            .any(|a| a.id == AlarmId::Aws3 && a.halt.is_none()));
        assert!(r.alarms.iter().any(|a| a.id == AlarmId::Aws3
            && a.halt == Some(HaltScope::BoxVersion(P1.into()))
            && a.detail.contains("second")));
    }

    #[test]
    fn no_alias_or_no_create_key_is_unresolved_not_an_alarm() {
        let r = resolve(&[], &wanted(&[P1]), &cfg());
        assert!(r.unresolved.contains_key(P1) && r.alarms.is_empty());
        let r = resolve(
            &[alias(
                "a",
                P1,
                "k9",
                admin_session(),
                "2026-12-09T08:01:00Z",
            )],
            &wanted(&[P1]),
            &cfg(),
        );
        assert!(r.unresolved.contains_key(P1) && r.keys.is_empty());
    }

    fn on_key(id: &str, name: &str, who: &str, key: &str) -> Value {
        let mut e = ev(id, name, who, "2026-12-10T08:00:00Z");
        e["requestParameters"] = json!({"keyId": key});
        e
    }

    fn sealing() -> BTreeMap<String, String> {
        BTreeMap::from([(arn("k1"), P1.to_string()), (arn("k2"), P2.to_string())])
    }

    /// FORMATS §71.119, one positive and one negative case per rule.
    #[test]
    fn w_aws_15_rules() {
        let live = wanted(&[P1]); // P1 live, P2 switched off
        let check = |e: Value| control_changes(&[e], &sealing(), &live, &cfg());
        let deployer = "arn:aws:sts::111122223333:assumed-role/example-deployer/ci";
        // Grant/policy change: any attempt halts, denied ones and key-admin's included.
        let mut denied = on_key("g", "CreateGrant", admin_session(), "k1");
        denied["errorCode"] = json!("AccessDeniedException");
        let a = check(denied);
        assert_eq!(a[0].halt, Some(HaltScope::BoxVersion(P1.into())));
        assert!(a[0].detail.contains("denied attempt"));
        assert_eq!(
            check(on_key("p", "PutKeyPolicy", deployer, &arn("k2")))[0].halt,
            Some(HaltScope::BoxVersion(P2.into()))
        );
        // ...but only on a sealing key (negative).
        assert!(check(on_key("x", "CreateGrant", admin_session(), "other-key")).is_empty());
        // ScheduleKeyDeletion: key-admin on a switched-off version alarms only (positive)...
        let a = check(on_key("s", "ScheduleKeyDeletion", admin_session(), "k2"));
        assert_eq!((a[0].id, a[0].halt.clone()), (AlarmId::Aws15, None));
        // ...on a live version, or by anyone else, halts (negative).
        assert!(
            check(on_key("s2", "ScheduleKeyDeletion", admin_session(), "k1"))[0]
                .halt
                .is_some()
        );
        assert!(
            check(on_key("s3", "ScheduleKeyDeletion", deployer, "k2"))[0]
                .halt
                .is_some()
        );
        // DisableKey / CancelKeyDeletion: alarm on a switched-off version, halt on a live one.
        assert!(check(on_key("d", "DisableKey", admin_session(), "k2"))[0]
            .halt
            .is_none());
        assert!(check(on_key("d2", "DisableKey", admin_session(), "k1"))[0]
            .halt
            .is_some());
        assert!(
            check(on_key("c", "CancelKeyDeletion", admin_session(), "k2"))[0]
                .halt
                .is_none()
        );
        assert!(
            check(on_key("c2", "CancelKeyDeletion", admin_session(), "k1"))[0]
                .halt
                .is_some()
        );
        // Ordinary use of a sealing key is not a control change (negative).
        assert!(check(on_key("u", "Decrypt", deployer, "k1")).is_empty());
    }

    /// FORMATS §71.142 (B): a staging sealing key made outside key-admin, pinned by key id and
    /// policy JCS SHA-256. The pinned alias resolves (W-AWS-3 ALARM only, no HALT); a CreateKey of
    /// it whose policy hash differs HALTs its version; an unpinned non-key-admin alias still
    /// HALTs; an alias to another key HALTs; the pin resolves even without the alias in the trail.
    #[test]
    fn pinned_staging_sealing_keys_resolve_and_a_policy_mismatch_halts() {
        let sso = "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_example-admin_x/alice";
        let policy = r#"{"Version":"2012-10-17","Statement":[{"Sid":"A","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":["kms:DescribeKey"],"Resource":"*"}]}"#;
        // Same document, other whitespace and key order: the JCS hash is the same.
        let reformatted = "{\n  \"Statement\" : [ {\"Resource\":\"*\",\"Sid\":\"A\",\"Effect\":\"Allow\",\n \"Action\":[\"kms:DescribeKey\"],\"Principal\":{\"AWS\":\"arn:aws:iam::111122223333:root\"}} ],\n  \"Version\" : \"2012-10-17\"\n}";
        let h = policy_jcs_sha256(policy).unwrap();
        assert_eq!(policy_jcs_sha256(reformatted).as_deref(), Some(h.as_str()));
        let mut c = cfg();
        c.pins = vec![SealingPin {
            pcr0: P1.into(),
            key_id: "k1".into(),
            policy_jcs_sha256: h.clone(),
        }];
        let ck = |pol: &str| {
            let mut e = create_key("k", "k1", sso);
            e["requestParameters"] = json!({"policy": pol});
            e
        };
        let halts = |r: &Resolved| r.alarms.iter().filter(|a| a.halt.is_some()).count();
        // Pinned: resolves, the admin's alias is an ALARM, no HALT.
        let recs = vec![
            ck(reformatted),
            alias("a", P1, "k1", sso, "2026-12-09T08:01:00Z"),
        ];
        let r = resolve(&recs, &wanted(&[P1]), &c);
        assert_eq!(r.keys.get(&arn("k1")).map(String::as_str), Some(P1));
        assert!(r.unresolved.is_empty(), "{r:?}");
        assert_eq!(halts(&r), 0, "{:?}", r.alarms);
        assert_eq!(r.alarms.len(), 1);
        assert!(r.alarms[0].detail.contains("pinned key"), "{:?}", r.alarms);
        // Without either event in the verified trail, the pin alone resolves it.
        let r = resolve(&[], &wanted(&[P1]), &c);
        assert_eq!(r.keys.get(&arn("k1")).map(String::as_str), Some(P1));
        assert!(r.alarms.is_empty());
        // A CreateKey of the pinned key with another policy (or none) HALTs its version.
        let other = policy.replace("DescribeKey", "PutKeyPolicy");
        for bad in [ck(&other), create_key("k", "k1", sso)] {
            let r = resolve(&[bad], &wanted(&[P1]), &c);
            assert_eq!(halts(&r), 1, "{:?}", r.alarms);
            assert_eq!(r.alarms[0].id, AlarmId::Aws15);
            assert_eq!(r.alarms[0].halt, Some(HaltScope::BoxVersion(P1.into())));
        }
        // The admin's alias for the pinned PCR0 to ANOTHER key, and an unpinned PCR0's admin
        // alias (activated or not), still HALT.
        let r = resolve(
            &[alias("a", P1, "k9", sso, "2026-12-09T08:01:00Z")],
            &wanted(&[P1]),
            &c,
        );
        assert!(halts(&r) >= 1, "{:?}", r.alarms);
        for w in [wanted(&[P2]), wanted(&[])] {
            let r = resolve(&[alias("b", P2, "k2", sso, "2026-12-09T08:01:00Z")], &w, &c);
            assert_eq!(halts(&r), 1, "{:?}", r.alarms);
            assert_eq!(r.alarms[0].halt, Some(HaltScope::BoxVersion(P2.into())));
        }
        // A pinned key, once resolved, is guarded by W-AWS-15 like any sealing key.
        let mut pkp = ev("p", "PutKeyPolicy", sso, "2026-12-10T08:00:00Z");
        pkp["requestParameters"] = json!({"keyId": "k1", "policy": policy});
        let keys = resolve(&[], &wanted(&[P1]), &c).keys;
        let a = control_changes(&[pkp], &keys, &wanted(&[P1]), &c);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].halt, Some(HaltScope::BoxVersion(P1.into())));
    }
}
