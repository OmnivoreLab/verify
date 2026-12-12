//! AWS account changes seen in CloudTrail (ALARMS.md W-AWS-1..5 and the trail part of W-AWS-9).
//!
//! These events are alarms whoever makes them. Most are expected (key-admin at activation), and people
//! confirm each one. They are judged on every box-account event, whatever its principal.

use crate::alarm::{Alarm, AlarmId};
use crate::trail::TrailEvent;

/// Configuration for the account-change checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AwsConfig {
    /// Accounts whose events are judged (signing, and operations for the trail itself).
    pub accounts: Vec<String>,
    /// The key-admin role ARN(s) (`arn:aws:iam::<acct>:role/<name>`).
    pub key_admin_role_arns: Vec<String>,
    /// The door EC2 instance role(s) (FORMATS §63.7) and the signing bucket its `sealed/` grant is in.
    pub door_role_arns: Vec<String>,
    pub signing_bucket: String,
    /// The named deployer principals: the only ones whose
    /// CloudFormation stack creation or `cdk-*` role assumption isn't W-AWS-13. Role ARNs; an assumed-role
    /// session of one counts as it.
    pub deployer_arns: Vec<String>,
}

const ALIAS_OPS: [&str; 3] = ["CreateAlias", "UpdateAlias", "DeleteAlias"];
const RESTORE_OPS: [&str; 2] = ["CancelKeyDeletion", "EnableKey"];
const TRAIL_OPS: [&str; 5] = [
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutEventSelectors",
    "PutInsightSelectors",
];

fn in_accounts(cfg: &AwsConfig, e: &TrailEvent) -> bool {
    e.account_id
        .as_deref()
        .is_some_and(|a| cfg.accounts.iter().any(|b| b == a))
}

fn alarm(id: AlarmId, e: &TrailEvent, detail: String) -> Alarm {
    Alarm {
        id,
        subject: format!("event {}", e.event_id),
        detail,
        halt: None,
    }
}

/// Door-role S3 calls allowed by FORMATS §63.7: object get/put under `sealed/`, and listings with a
/// `sealed/` prefix, in the signing bucket.
fn door_s3_allowed(cfg: &AwsConfig, e: &TrailEvent) -> bool {
    if e.s3_bucket.as_deref() != Some(cfg.signing_bucket.as_str()) {
        return false;
    }
    let sealed = |v: &Option<String>| {
        v.as_deref()
            .is_some_and(|k| k.starts_with("sealed/") && !k.contains(".."))
    };
    match e.event_name.as_str() {
        "GetObject" | "HeadObject" | "PutObject" => sealed(&e.s3_key),
        "ListObjects" | "ListObjectsV2" | "ListObjectVersions" | "ListBucket"
        | "ListBucketVersions" => sealed(&e.s3_prefix),
        _ => false,
    }
}

fn is_door(cfg: &AwsConfig, e: &TrailEvent) -> bool {
    let Some(p) = e.principal_arn.as_deref() else {
        return false;
    };
    cfg.door_role_arns.iter().any(|r| {
        r == p || crate::kms_match::assumed_role_prefix(r).is_some_and(|pre| p.starts_with(&pre))
    })
}

fn who(e: &TrailEvent) -> &str {
    e.principal_arn.as_deref().unwrap_or("(unknown principal)")
}

/// Door uploads per PCR0 allowed within [`DOOR_PUT_WINDOW_MS`]: a genuine door writes about one per
/// box version (a rare reseal adds one more).
pub const DOOR_PUTS_PER_WINDOW: usize = 2;
pub const DOOR_PUT_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;

/// `sealed/<96 lowercase hex>/box-keys-<n:04>.json` (n >= 1, canonical) → the PCR0.
fn sealed_name_pcr0(key: &str) -> Option<&str> {
    let rest = key.strip_prefix("sealed/")?;
    let (pcr0, file) = rest.split_once('/')?;
    let n = file.strip_prefix("box-keys-")?.strip_suffix(".json")?;
    let hex = pcr0.len() == 96
        && pcr0
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    // box-attest-seal parse_sealed_object_key: `{n:04}` for n in 1..=u32::MAX (4 to 10 digits,
    // zero-padded only up to 4, never 0000, no other leading zeros).
    let num = n.bytes().all(|b| b.is_ascii_digit())
        && n.parse::<u32>()
            .is_ok_and(|v| v >= 1 && format!("{v:04}") == n);
    (hex && num).then_some(pcr0)
}

/// W-AWS-11: door PutObject under `sealed/` in the signing bucket — a stray name, or more than
/// [`DOOR_PUTS_PER_WINDOW`] for one PCR0 within any 24-hour window (refused attempts count too).
fn door_put_volume(cfg: &AwsConfig, events: &[TrailEvent]) -> Vec<Alarm> {
    let mut out = Vec::new();
    let mut per_pcr0: std::collections::BTreeMap<&str, Vec<(i64, &str)>> = Default::default();
    for e in events
        .iter()
        .filter(|e| in_accounts(cfg, e) && is_door(cfg, e))
    {
        if e.event_source != "s3.amazonaws.com"
            || e.event_name != "PutObject"
            || e.s3_bucket.as_deref() != Some(cfg.signing_bucket.as_str())
        {
            continue;
        }
        let Some(key) = e.s3_key.as_deref().filter(|k| k.starts_with("sealed/")) else {
            continue;
        };
        match sealed_name_pcr0(key) {
            // A 412 (PreconditionFailed) only says the name existed: a lost create-only race of a
            // multi-instance first boot, not new junk; it is not counted.
            Some(_) if e.error_code.as_deref() == Some("PreconditionFailed") => {}
            Some(pcr0) => per_pcr0
                .entry(pcr0)
                .or_default()
                .push((e.event_time_ms, &e.event_id)),
            None => out.push(alarm(
                AlarmId::Aws11,
                e,
                format!(
                    "door upload with a stray name: {key:?} (error: {})",
                    e.error_code.as_deref().unwrap_or("none")
                ),
            )),
        }
    }
    for (pcr0, mut puts) in per_pcr0 {
        puts.sort();
        let mut start = 0;
        for end in 0..puts.len() {
            while puts[end].0 - puts[start].0 > DOOR_PUT_WINDOW_MS {
                start += 1;
            }
            if end + 1 - start > DOOR_PUTS_PER_WINDOW {
                out.push(Alarm {
                    id: AlarmId::Aws11,
                    subject: format!("pcr0 {pcr0}"),
                    detail: format!(
                        "{} door uploads under sealed/{pcr0}/ within 24 hours (events {} .. {}); a multi-instance first boot of one version can cause this, otherwise a flood",
                        end + 1 - start,
                        puts[start].1,
                        puts[end].1
                    ),
                    halt: None,
                });
                break;
            }
        }
    }
    out
}

/// W-AWS-13: what the admin guardrails require an alarm on, from any principal:
/// every action the guardrail policies deny, and the IAM changes they can't deny. (`PutKeyPolicy`, alias changes,
/// trail changes and `UpdateAssumeRolePolicy` are already W-AWS-2, W-AWS-3, W-AWS-9 and W-AWS-12.) CloudTrail
/// `eventName`s, each as CloudTrail names it.
const GUARDRAIL_EVENTS: &[(&str, &[&str])] = &[
    (
        "iam.amazonaws.com",
        &[
            // Unguardable creation of principals and credentials.
            "CreateUser",
            "CreateRole",
            "CreateAccessKey",
            "PutUserPolicy",
            "AttachUserPolicy",
            // Group membership and the guardrail policy itself.
            "AddUserToGroup",
            "RemoveUserFromGroup",
            "DetachGroupPolicy",
            "DetachRolePolicy",
            "CreatePolicyVersion",
            "SetDefaultPolicyVersion",
            "DeletePolicyVersion",
            "DeletePolicy",
            // Changes to the door, box, key-admin or publisher roles.
            "PutRolePolicy",
            "DeleteRolePolicy",
            "AttachRolePolicy",
            "DeleteRole",
            "UpdateRole",
            "PutRolePermissionsBoundary",
            "DeleteRolePermissionsBoundary",
            "TagRole",
            "UntagRole",
            "UpdateRoleDescription",
            "AddRoleToInstanceProfile",
            "RemoveRoleFromInstanceProfile",
            "DeleteGroup",
            // Same risk as access keys: console passwords for new or existing users.
            "CreateLoginProfile",
            "UpdateLoginProfile",
        ],
    ),
    (
        "ec2.amazonaws.com",
        &[
            // The door instance.
            "ModifyInstanceAttribute",
            "ModifyInstanceMetadataOptions",
            "AssociateIamInstanceProfile",
            "ReplaceIamInstanceProfileAssociation",
            "DisassociateIamInstanceProfile",
            "CreateReplaceRootVolumeTask",
            "StopInstances",
            "StartInstances",
            "RebootInstances",
            "TerminateInstances",
            "AttachVolume",
            "DetachVolume",
            "CreateTags",
            "DeleteTags",
            "ResetInstanceAttribute",
            // iam:PassRole is no event of its own: it shows where a role is used (an instance profile).
            "RunInstances",
            // Its egress IP.
            "AssociateAddress",
            "DisassociateAddress",
            "ReleaseAddress",
            // Its network.
            "ModifyVpcEndpoint",
            "DeleteVpcEndpoints",
            "AuthorizeSecurityGroupIngress",
            "AuthorizeSecurityGroupEgress",
            "RevokeSecurityGroupIngress",
            "RevokeSecurityGroupEgress",
            "ModifySecurityGroupRules",
            "CreateRoute",
            "ReplaceRoute",
            "DeleteRoute",
            "ReplaceRouteTableAssociation",
            "ModifyNetworkInterfaceAttribute",
            "DeleteSecurityGroup",
            "AssociateRouteTable",
            "DisassociateRouteTable",
            // A shell path user data can't remove.
            "EnableSerialConsoleAccess",
        ],
    ),
    (
        "s3.amazonaws.com",
        &[
            "PutBucketPolicy",
            "DeleteBucketPolicy",
            "PutBucketEncryption",
            "DeleteBucketEncryption",
            "PutBucketOwnershipControls",
            "DeleteBucketOwnershipControls",
            "PutBucketLifecycle",
            "DeleteBucketLifecycle",
            "PutObjectLockConfiguration",
            "PutBucketVersioning",
            "PutBucketPublicAccessBlock",
            "DeleteBucketPublicAccessBlock",
            "PutBucketRequestPayment",
            "PutBucketAcl",
        ],
    ),
];

/// CloudFormation creation that runs with someone's rights: alarms unless a named deployer made it.
const DEPLOY_EVENTS: [&str; 10] = [
    "CreateStack",
    "CreateStackSet",
    "CreateChangeSet",
    "UpdateStack",
    "DeleteStack",
    "ExecuteChangeSet",
    "SetStackPolicy",
    "UpdateTerminationProtection",
    "UpdateStackSet",
    "DeleteStackSet",
];

fn is_deployer(cfg: &AwsConfig, e: &TrailEvent) -> bool {
    let Some(p) = e.principal_arn.as_deref() else {
        return false;
    };
    cfg.deployer_arns.iter().any(|d| {
        d == p || crate::kms_match::assumed_role_prefix(d).is_some_and(|pre| p.starts_with(&pre))
    })
}

/// A step inside a CDK deploy: made by a `cdk-*` role session (the deploy role creating a change set, or handing
/// on to the CloudFormation execution role), or by an AWS service with no principal ARN (CloudFormation itself
/// assuming `cdk-*-cfn-exec-role`). The guarded step is how a `cdk-*` role was first assumed, and that stays judged:
/// only named deployers may (qa review of W-AWS-13: otherwise every deploy alarms).
fn inside_cdk_deploy(e: &TrailEvent) -> bool {
    match e.principal_arn.as_deref() {
        None => e.event_source == "sts.amazonaws.com",
        Some(p) => p
            .split_once(":assumed-role/")
            .is_some_and(|(_, rest)| rest.starts_with("cdk-")),
    }
}

fn guardrail(cfg: &AwsConfig, e: &TrailEvent) -> Option<Alarm> {
    let name = e.event_name.as_str();
    let what = if GUARDRAIL_EVENTS
        .iter()
        .any(|(src, names)| *src == e.event_source && names.contains(&name))
    {
        name.to_string()
    } else if e.event_source == "cloudformation.amazonaws.com"
        && DEPLOY_EVENTS.contains(&name)
        && !is_deployer(cfg, e)
        && !inside_cdk_deploy(e)
    {
        format!("{name} by a principal that is not a named deployer")
    } else if e.event_source == "sts.amazonaws.com"
        && name.starts_with("AssumeRole")
        && e.assumed_role_arn
            .as_deref()
            .is_some_and(|r| r.contains(":role/cdk-"))
        && !is_deployer(cfg, e)
        && !inside_cdk_deploy(e)
    {
        format!("{name} of a cdk-* role by a principal that is not a named deployer")
    } else {
        return None;
    };
    Some(alarm(
        AlarmId::Aws13,
        e,
        format!(
            "admin guardrail: {what} by {} (error: {})",
            who(e),
            e.error_code.as_deref().unwrap_or("none")
        ),
    ))
}
/// W-AWS-1..4 and W-AWS-9 (trail control) from CloudTrail events.
pub fn check(cfg: &AwsConfig, events: &[TrailEvent]) -> Vec<Alarm> {
    let mut out = Vec::new();
    for e in events.iter().filter(|e| in_accounts(cfg, e)) {
        let name = e.event_name.as_str();
        match e.event_source.as_str() {
            "sts.amazonaws.com" if name.starts_with("AssumeRole") => {
                if e.assumed_role_arn
                    .as_deref()
                    .is_some_and(|r| cfg.key_admin_role_arns.iter().any(|k| k == r))
                {
                    out.push(alarm(
                        AlarmId::Aws1,
                        e,
                        format!(
                            "key-admin session started by {} ({name}, error: {})",
                            who(e),
                            e.error_code.as_deref().unwrap_or("none")
                        ),
                    ));
                }
            }
            "kms.amazonaws.com" => {
                let key = e.key_arn.as_deref().unwrap_or("(no key)");
                if name == "PutKeyPolicy" {
                    out.push(alarm(
                        AlarmId::Aws2,
                        e,
                        format!("PutKeyPolicy on {key} by {}", who(e)),
                    ));
                } else if ALIAS_OPS.contains(&name) {
                    out.push(alarm(
                        AlarmId::Aws3,
                        e,
                        format!("{name} on {key} by {}", who(e)),
                    ));
                } else if RESTORE_OPS.contains(&name) {
                    out.push(alarm(
                        AlarmId::Aws4,
                        e,
                        format!("{name} on {key} by {}", who(e)),
                    ));
                }
            }
            "s3.amazonaws.com" if is_door(cfg, e) && !door_s3_allowed(cfg, e) => {
                out.push(Alarm {
                    id: AlarmId::Aws10,
                    subject: format!("event {}", e.event_id),
                    detail: format!(
                        "door role {name} on bucket {} key {} prefix {} (error: {})",
                        e.s3_bucket.as_deref().unwrap_or("-"),
                        e.s3_key.as_deref().unwrap_or("-"),
                        e.s3_prefix.as_deref().unwrap_or("-"),
                        e.error_code.as_deref().unwrap_or("none")
                    ),
                    halt: Some(crate::alarm::HaltScope::All),
                });
            }
            "cloudtrail.amazonaws.com" if TRAIL_OPS.contains(&name) => {
                out.push(alarm(AlarmId::Aws9, e, format!("{name} by {}", who(e))));
            }
            // a role's trust policy is set at creation (or by the activation tool
            // for the box role); any later change, to any role, is for people to confirm.
            "iam.amazonaws.com" if name == "UpdateAssumeRolePolicy" => {
                out.push(alarm(
                    AlarmId::Aws12,
                    e,
                    format!(
                        "UpdateAssumeRolePolicy by {} (error: {})",
                        who(e),
                        e.error_code.as_deref().unwrap_or("none")
                    ),
                ));
            }
            _ => {}
        }
    }
    out.extend(
        events
            .iter()
            .filter(|e| in_accounts(cfg, e))
            .filter_map(|e| guardrail(cfg, e)),
    );
    out.extend(door_put_volume(cfg, events));
    out
}

/// W-AWS-5: the number of exchange keys grew since the last pass.
pub fn exchange_key_growth(previous: Option<usize>, now: usize) -> Option<Alarm> {
    match previous {
        Some(p) if now > p => Some(Alarm {
            id: AlarmId::Aws5,
            subject: "exchange keys".into(),
            detail: format!("exchange keys grew from {p} to {now}"),
            halt: None,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const ACCT: &str = "111122223333";
    const ADMIN_ROLE: &str = "arn:aws:iam::111122223333:role/pb-key-admin";

    fn cfg() -> AwsConfig {
        AwsConfig {
            accounts: vec![ACCT.into()],
            key_admin_role_arns: vec![ADMIN_ROLE.into()],
            door_role_arns: vec!["arn:aws:iam::111122223333:role/pb-door".into()],
            signing_bucket: "pb-signing".into(),
            deployer_arns: vec!["arn:aws:iam::111122223333:role/pb-deployer".into()],
        }
    }

    fn ev(id: &str, source: &str, name: &str) -> TrailEvent {
        TrailEvent {
            event_id: id.into(),
            event_time_ms: 0,
            event_source: source.into(),
            event_name: name.into(),
            request_id: Some("r".into()),
            user_agent: None,
            principal_arn: Some("arn:aws:sts::111122223333:assumed-role/pb-key-admin/alice".into()),
            access_key_id: None,
            account_id: Some(ACCT.into()),
            key_arn: Some("arn:aws:kms:eu-central-1:111122223333:key/k".into()),
            key_refs: vec!["arn:aws:kms:eu-central-1:111122223333:key/k".into()],
            encryption_context: BTreeMap::new(),
            error_code: None,
            created_key_arn: None,
            created_policy_jcs_sha256: None,
            policy_pcr0s: None,
            alias_name: None,
            alias_target: None,
            assumed_role_arn: None,
            recipient_attested: false,
            s3_bucket: None,
            s3_key: None,
            s3_prefix: None,
        }
    }

    #[test]
    fn account_changes_alarm() {
        let mut assume = ev("a", "sts.amazonaws.com", "AssumeRole");
        assume.assumed_role_arn = Some(ADMIN_ROLE.into());
        let mut other_role = ev("b", "sts.amazonaws.com", "AssumeRole");
        other_role.assumed_role_arn = Some("arn:aws:iam::111122223333:role/pb-box".into());
        let mut foreign = ev("z", "kms.amazonaws.com", "PutKeyPolicy");
        foreign.account_id = Some("999999999999".into());
        let events = [
            assume,
            other_role,
            ev("c", "kms.amazonaws.com", "PutKeyPolicy"),
            ev("d", "kms.amazonaws.com", "UpdateAlias"),
            ev("e", "kms.amazonaws.com", "CancelKeyDeletion"),
            ev("f", "kms.amazonaws.com", "EnableKey"),
            ev("g", "cloudtrail.amazonaws.com", "StopLogging"),
            ev("h", "kms.amazonaws.com", "Sign"),
            ev("i", "cloudtrail.amazonaws.com", "StartLogging"),
            foreign,
        ];
        let got: Vec<_> = check(&cfg(), &events)
            .iter()
            .map(|a| (a.id, a.subject.clone()))
            .collect();
        let want: Vec<_> = [
            (AlarmId::Aws1, "a"),
            (AlarmId::Aws2, "c"),
            (AlarmId::Aws3, "d"),
            (AlarmId::Aws4, "e"),
            (AlarmId::Aws4, "f"),
            (AlarmId::Aws9, "g"),
        ]
        .iter()
        .map(|(i, s)| (*i, format!("event {s}")))
        .collect();
        assert_eq!(got, want);
    }

    // FORMATS §63.7: the door role's S3 use is sealed/ get/put/list in the signing bucket only;
    // anything else halts All (denied attempts too).
    #[test]
    fn door_s3_scope() {
        let door = |id: &str, name: &str, bucket: &str, key: Option<&str>, prefix: Option<&str>| {
            let mut e = ev(id, "s3.amazonaws.com", name);
            e.principal_arn = Some("arn:aws:sts::111122223333:assumed-role/pb-door/i-0abc".into());
            e.s3_bucket = Some(bucket.into());
            e.s3_key = key.map(Into::into);
            e.s3_prefix = prefix.map(Into::into);
            e
        };
        let p = "sealed/ab/";
        let events = [
            door(
                "ok1",
                "GetObject",
                "pb-signing",
                Some("sealed/ab/box-keys-0001.json"),
                None,
            ),
            door(
                "ok2",
                "PutObject",
                "pb-signing",
                Some("sealed/ab/box-keys-0002.json"),
                None,
            ),
            door("ok3", "ListObjectVersions", "pb-signing", None, Some(p)),
            door(
                "bad1",
                "GetObject",
                "pb-signing",
                Some("identities/x"),
                None,
            ),
            door(
                "bad2",
                "DeleteObject",
                "pb-signing",
                Some("sealed/ab/box-keys-0001.json"),
                None,
            ),
            door("bad3", "GetObject", "pb-ops", Some("sealed/x"), None),
            door("bad4", "ListObjectVersions", "pb-signing", None, Some("")),
            door(
                "bad5",
                "PutObject",
                "pb-signing",
                Some("sealed/../keys/x"),
                None,
            ),
        ];
        let got: Vec<_> = check(&cfg(), &events)
            .into_iter()
            // This test is about W-AWS-10; its short fake PCR0s are W-AWS-11 stray names.
            .filter(|a| a.id == AlarmId::Aws10)
            .map(|a| (a.id, a.subject, a.halt))
            .collect();
        let want: Vec<_> = ["bad1", "bad2", "bad3", "bad4", "bad5"]
            .iter()
            .map(|s| {
                (
                    AlarmId::Aws10,
                    format!("event {s}"),
                    Some(crate::alarm::HaltScope::All),
                )
            })
            .collect();
        assert_eq!(got, want);
        // The box role's own S3 calls are not judged here.
        let mut boxed = door(
            "x",
            "DeleteObject",
            "pb-signing",
            Some("identities/x"),
            None,
        );
        boxed.principal_arn = Some("arn:aws:sts::111122223333:assumed-role/pb-box/s".into());
        assert!(check(&cfg(), &[boxed]).is_empty());
    }

    #[test]
    fn exchange_growth() {
        assert_eq!(
            exchange_key_growth(None, 5),
            None,
            "first pass sets the baseline"
        );
        assert_eq!(exchange_key_growth(Some(5), 5), None);
        assert_eq!(exchange_key_growth(Some(5), 4), None);
        assert_eq!(
            exchange_key_growth(Some(5), 6).map(|a| a.id),
            Some(AlarmId::Aws5)
        );
    }

    // W-AWS-11 (box-main 3b-1 A-1): door uploads under sealed/ — stray names alarm one by one; more
    // than two per PCR0 within 24 hours alarm once; refused attempts count; other principals,
    // buckets and the genuine one-per-version pattern don't.
    #[test]
    fn door_upload_volume() {
        let a = "a".repeat(96);
        let b = "b".repeat(96);
        let put = |id: &str, t: i64, key: &str| {
            let mut e = ev(id, "s3.amazonaws.com", "PutObject");
            e.principal_arn = Some("arn:aws:sts::111122223333:assumed-role/pb-door/i-0abc".into());
            e.event_time_ms = t;
            e.s3_bucket = Some("pb-signing".into());
            e.s3_key = Some(key.into());
            e
        };
        let h = 60 * 60 * 1000;
        let name = |p: &str, n: u32| format!("sealed/{p}/box-keys-{n:04}.json");
        let w11 = |events: &[TrailEvent]| {
            door_put_volume(&cfg(), events)
                .into_iter()
                .map(|a| a.subject)
                .collect::<Vec<_>>()
        };
        // Genuine: one per version, a reseal a day later, another version.
        assert!(w11(&[
            put("1", 0, &name(&a, 1)),
            put("2", 25 * h, &name(&a, 2)),
            put("3", h, &name(&b, 1))
        ])
        .is_empty());
        // Three for one PCR0 within 24 hours (one refused) -> one alarm for that PCR0.
        let mut refused = put("6", 3 * h, &name(&a, 3));
        refused.error_code = Some("AccessDenied".into());
        assert_eq!(
            w11(&[
                put("4", 0, &name(&a, 1)),
                put("5", h, &name(&a, 2)),
                refused,
                put("7", 2 * h, &name(&a, 4))
            ]),
            vec![format!("pcr0 {a}")]
        );
        // Spread over more than 24 hours: fine.
        assert!(w11(&[
            put("8", 0, &name(&a, 1)),
            put("9", 13 * h, &name(&a, 2)),
            put("10", 26 * h, &name(&a, 3))
        ])
        .is_empty());
        // Stray names: each alarms.
        let stray = [
            "sealed/ab/box-keys-0001.json".to_string(),
            format!("sealed/{a}/junk.json"),
            format!("sealed/{a}/box-keys-1.json"),
            format!("sealed/{}/box-keys-0001.json", "A".repeat(96)),
            format!("sealed/{a}/x/box-keys-0001.json"),
            format!("sealed/{a}/box-keys-0000.json"),
            format!("sealed/{a}/box-keys-00010.json"),
            format!("sealed/{a}/box-keys-4294967296.json"),
        ];
        let evs: Vec<_> = stray
            .iter()
            .enumerate()
            .map(|(i, k)| put(&format!("s{i}"), 0, k))
            .collect();
        assert_eq!(w11(&evs).len(), stray.len());
        // Canonical names past 9999 (after a planted 9999 the genuine write is 10000) are not stray.
        assert!(w11(&[
            put("g1", 0, &name(&a, 10_000)),
            put("g2", 0, &name(&b, u32::MAX))
        ])
        .is_empty());
        // Lost create-only races (412) of a multi-instance first boot are not counted.
        let race = |id: &str| {
            let mut e = put(id, h, &name(&a, 1));
            e.error_code = Some("PreconditionFailed".into());
            e
        };
        assert!(w11(&[
            put("r0", 0, &name(&a, 1)),
            race("r1"),
            race("r2"),
            race("r3"),
            race("r4")
        ])
        .is_empty());
        // Not the door, another bucket, or not under sealed/: not W-AWS-11.
        let mut other = put("o1", 0, "sealed/ab/x");
        other.principal_arn = Some("arn:aws:sts::111122223333:assumed-role/pb-box/x".into());
        let mut bucket = put("o2", 0, "sealed/ab/x");
        bucket.s3_bucket = Some("elsewhere".into());
        assert!(w11(&[other, bucket, put("o3", 0, "identities/x")]).is_empty());
        // Wired into check().
        let all = check(&cfg(), &[put("c1", 0, "sealed/ab/x")]);
        assert!(all.iter().any(|x| x.id == AlarmId::Aws11), "{all:?}");
    }

    // Test review: every alias op raises W-AWS-3 and every trail-control op W-AWS-9;
    // StartLogging raises nothing.
    #[test]
    fn alias_and_trail_ops_all_alarm() {
        for (src, op, id) in [
            ("kms.amazonaws.com", "CreateAlias", AlarmId::Aws3),
            ("kms.amazonaws.com", "UpdateAlias", AlarmId::Aws3),
            ("kms.amazonaws.com", "DeleteAlias", AlarmId::Aws3),
            ("cloudtrail.amazonaws.com", "StopLogging", AlarmId::Aws9),
            ("cloudtrail.amazonaws.com", "DeleteTrail", AlarmId::Aws9),
            ("cloudtrail.amazonaws.com", "UpdateTrail", AlarmId::Aws9),
            (
                "cloudtrail.amazonaws.com",
                "PutEventSelectors",
                AlarmId::Aws9,
            ),
            (
                "cloudtrail.amazonaws.com",
                "PutInsightSelectors",
                AlarmId::Aws9,
            ),
        ] {
            let got: Vec<_> = check(&cfg(), &[ev("x", src, op)])
                .into_iter()
                .map(|a| a.id)
                .collect();
            assert_eq!(got, [id], "{op}");
        }
        assert!(check(
            &cfg(),
            &[ev("y", "cloudtrail.amazonaws.com", "StartLogging")]
        )
        .is_empty());
        // W-AWS-12: UpdateAssumeRolePolicy on any role, successful or
        // refused, in a judged account; other IAM calls and other accounts stay quiet.
        let got: Vec<_> = check(
            &cfg(),
            &[ev("u", "iam.amazonaws.com", "UpdateAssumeRolePolicy")],
        )
        .into_iter()
        .map(|a| a.id)
        .collect();
        assert_eq!(got, [AlarmId::Aws12]);
        let mut refused = ev("r", "iam.amazonaws.com", "UpdateAssumeRolePolicy");
        refused.error_code = Some("AccessDenied".into());
        assert_eq!(check(&cfg(), &[refused]).len(), 1, "refused still alarms");
        assert!(check(&cfg(), &[ev("g", "iam.amazonaws.com", "GetRole")]).is_empty());
        let mut foreign = ev("f", "iam.amazonaws.com", "UpdateAssumeRolePolicy");
        foreign.account_id = Some("999999999999".into());
        assert!(check(&cfg(), &[foreign]).is_empty(), "not a judged account");
    }

    // W-AWS-13: a sample from each service alarms from any principal,
    // refused or not; stack creation and cdk-* assumption alarm unless a named deployer made them.
    #[test]
    fn admin_guardrails() {
        let ids = |events: &[TrailEvent]| -> Vec<AlarmId> {
            check(&cfg(), events).into_iter().map(|a| a.id).collect()
        };
        for (src, name) in [
            ("iam.amazonaws.com", "CreateUser"),
            ("iam.amazonaws.com", "AttachUserPolicy"),
            ("iam.amazonaws.com", "AddUserToGroup"),
            ("iam.amazonaws.com", "SetDefaultPolicyVersion"),
            ("ec2.amazonaws.com", "ModifyInstanceAttribute"),
            ("ec2.amazonaws.com", "DisassociateAddress"),
            ("ec2.amazonaws.com", "EnableSerialConsoleAccess"),
            ("s3.amazonaws.com", "PutBucketPolicy"),
            ("s3.amazonaws.com", "PutObjectLockConfiguration"),
        ] {
            assert_eq!(ids(&[ev("g", src, name)]), [AlarmId::Aws13], "{name}");
            let mut refused = ev("r", src, name);
            refused.error_code = Some("AccessDenied".into());
            assert_eq!(ids(&[refused]), [AlarmId::Aws13], "{name} refused");
        }
        let mut deployer = ev("d", "cloudformation.amazonaws.com", "CreateStack");
        deployer.principal_arn =
            Some("arn:aws:sts::111122223333:assumed-role/pb-deployer/ci".into());
        assert!(ids(&[deployer]).is_empty(), "named deployer");
        for name in ["CreateStack", "CreateStackSet", "CreateChangeSet"] {
            assert_eq!(
                ids(&[ev("c", "cloudformation.amazonaws.com", name)]),
                [AlarmId::Aws13],
                "{name}"
            );
        }
        let mut cdk = ev("k", "sts.amazonaws.com", "AssumeRole");
        cdk.assumed_role_arn =
            Some("arn:aws:iam::111122223333:role/cdk-hnb659fds-cfn-exec-role".into());
        assert_eq!(ids(&[cdk.clone()]), [AlarmId::Aws13]);
        cdk.principal_arn = Some("arn:aws:iam::111122223333:role/pb-deployer".into());
        assert!(ids(&[cdk]).is_empty(), "deployer assuming cdk-*");
        // Quiet: read-only calls, other CloudFormation calls, and other accounts.
        assert!(ids(&[
            ev("q1", "iam.amazonaws.com", "GetRole"),
            ev("q2", "cloudformation.amazonaws.com", "DescribeStacks")
        ])
        .is_empty());
        let mut foreign = ev("f", "iam.amazonaws.com", "CreateUser");
        foreign.account_id = Some("999999999999".into());
        assert!(ids(&[foreign]).is_empty());
    }

    // qa review of W-AWS-13: every listed event alarms; the deployer exemption can't be borrowed by a lookalike
    // role; web-identity assumption of cdk-* is judged too; steps inside a CDK deploy are quiet.
    #[test]
    fn admin_guardrails_full_table_and_deploy_chain() {
        let ids = |events: &[TrailEvent]| -> Vec<AlarmId> {
            check(&cfg(), events).into_iter().map(|a| a.id).collect()
        };
        for (src, names) in GUARDRAIL_EVENTS {
            for name in *names {
                assert_eq!(ids(&[ev("t", src, name)]), [AlarmId::Aws13], "{src} {name}");
            }
        }
        for name in DEPLOY_EVENTS {
            assert_eq!(
                ids(&[ev("c", "cloudformation.amazonaws.com", name)]),
                [AlarmId::Aws13],
                "{name}"
            );
        }
        // A lookalike of the deployer's name is not the deployer.
        let mut evil = ev("e", "cloudformation.amazonaws.com", "CreateStack");
        evil.principal_arn =
            Some("arn:aws:sts::111122223333:assumed-role/pb-deployer-evil/x".into());
        assert_eq!(ids(&[evil]), [AlarmId::Aws13]);
        // Web-identity assumption of a cdk-* role by a non-deployer.
        let mut web = ev("w", "sts.amazonaws.com", "AssumeRoleWithWebIdentity");
        web.assumed_role_arn =
            Some("arn:aws:iam::111122223333:role/cdk-hnb659fds-deploy-role".into());
        web.principal_arn = Some("arn:aws:sts::111122223333:assumed-role/github-ci/run".into());
        assert_eq!(ids(&[web]), [AlarmId::Aws13]);
        // Inside a deploy: CloudFormation (no principal ARN) assuming the exec role, and the deploy role's
        // change set and execution.
        let mut cfn = ev("x", "sts.amazonaws.com", "AssumeRole");
        cfn.assumed_role_arn =
            Some("arn:aws:iam::111122223333:role/cdk-hnb659fds-cfn-exec-role".into());
        cfn.principal_arn = None;
        assert!(ids(&[cfn]).is_empty());
        for name in ["CreateChangeSet", "ExecuteChangeSet"] {
            let mut cs = ev("y", "cloudformation.amazonaws.com", name);
            cs.principal_arn = Some(
                "arn:aws:sts::111122223333:assumed-role/cdk-hnb659fds-deploy-role/session".into(),
            );
            assert!(ids(&[cs]).is_empty(), "{name} by the cdk deploy role");
        }
    }

    /// deployer_arns only quiets routine deploy events (W-AWS-13's stack creation
    /// and cdk-* assumption). The named deployer changing a key policy, a trail or a role's trust
    /// alarms exactly as anyone else would.
    #[test]
    fn the_deployer_exemption_never_quiets_key_trail_or_trust_changes() {
        for (source, name) in [
            ("kms.amazonaws.com", "PutKeyPolicy"),
            ("cloudtrail.amazonaws.com", "StopLogging"),
            ("cloudtrail.amazonaws.com", "UpdateTrail"),
            ("iam.amazonaws.com", "UpdateAssumeRolePolicy"),
        ] {
            let mut e = ev("x", source, name);
            e.principal_arn = Some("arn:aws:sts::111122223333:assumed-role/pb-deployer/ci".into());
            assert!(
                !check(&cfg(), &[e]).is_empty(),
                "{name} by the named deployer must alarm"
            );
        }
    }
}
