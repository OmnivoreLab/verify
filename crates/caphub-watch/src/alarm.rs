//! Alarms as ALARMS.md defines them.

use std::fmt;

/// What an alarm does (ALARMS.md "Action").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    /// Email the alarm list.
    Alarm,
    /// High severity: people investigate.
    High,
    /// Sign a scoped `off_switch` with the `watcher_off` key, and alarm.
    Halt,
}

/// The scope of a halt (ALARMS.md "HALT scope"). Mirrors pb-formats `SwitchScope` (the variants the
/// watcher uses). Ids are opaque strings, exactly as they appear in records and CloudTrail.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum HaltScope {
    All,
    Tenant(String),
    Account(String),
    BoxVersion(String),
}

macro_rules! alarm_ids {
    ($($(#[$doc:meta])* $v:ident => $code:literal, $act:ident;)*) => {
        /// The alarm ids in ALARMS.md, with their codes and actions.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum AlarmId { $($(#[$doc])* $v,)* }

        impl AlarmId {
            /// Every id, in ALARMS.md order.
            pub const ALL: &'static [AlarmId] = &[$(AlarmId::$v,)*];

            pub fn code(self) -> &'static str {
                match self { $(AlarmId::$v => $code,)* }
            }

            pub fn action(self) -> Action {
                match self { $(AlarmId::$v => Action::$act,)* }
            }
        }
    };
}

alarm_ids! {
    /// Unmatched KMS use.
    Kms1 => "W-KMS-1", Halt;
    /// A switch-edge call by the old box: an Alarm, not a W-KMS-1 HALT.
    Kms1Edge => "W-KMS-1-EDGE", Alarm;
    /// A duplicate nonce.
    Kms2 => "W-KMS-2", Halt;
    /// A nonce-only match that disagrees on principal, operation, key or time.
    Kms3 => "W-KMS-3", Halt;
    /// A `sent` whose signing calls all lost their answers.
    Kms4 => "W-KMS-4", High;
    /// An orphan `CreateKey`.
    Kms5 => "W-KMS-5", Alarm;
    /// A record with a request id that CloudTrail never logged.
    Kms6 => "W-KMS-6", Alarm;
    /// A key-admin session.
    Aws1 => "W-AWS-1", Alarm;
    /// `PutKeyPolicy`.
    Aws2 => "W-AWS-2", Alarm;
    /// An alias change.
    Aws3 => "W-AWS-3", Alarm;
    /// `CancelKeyDeletion` / `EnableKey`.
    Aws4 => "W-AWS-4", Alarm;
    /// More exchange keys.
    Aws5 => "W-AWS-5", Alarm;
    /// A trail switched off or changed, or a digest missing.
    Aws9 => "W-AWS-9", Alarm;
    /// The door role used S3 outside its `sealed/` grant.
    Aws10 => "W-AWS-10", Halt;
    /// Door-role uploads under `sealed/`: a stray name, or too many for one PCR0 (box-main 3b-1 A-1).
    Aws11 => "W-AWS-11", Alarm;
    /// A role's trust policy changed (`UpdateAssumeRolePolicy`, any role).
    Aws12 => "W-AWS-12", Alarm;
    /// An action the admin guardrails deny, or an unguardable IAM/CloudFormation change.
    Aws13 => "W-AWS-13", Alarm;
    /// A control change on a sealing key: grant/policy changes, deletion,
    /// disable or restore; the halt scope (if any) is carried in the alarm.
    Aws15 => "W-AWS-15", Alarm;
    /// A LIVE version whose sealing key could not be resolved (pre-trail or unresolved): a
    /// coverage gap, never a pass; the watcher exits 2 (amendment).
    Aws15Uncovered => "W-AWS-15-UNCOVERED", Alarm;
    /// A seq gap or repeat within a boot.
    Led1 => "W-LED-1", Alarm;
    /// `head_regressed`.
    Led2 => "W-LED-2", Alarm;
    /// `boot_overlap`.
    Led3 => "W-LED-3", Alarm;
    /// `head_conflict`.
    Led4 => "W-LED-4", High;
    /// `prev_verified = false`.
    Led5 => "W-LED-5", Alarm;
    /// `box-boots/latest` 404 after the first boot.
    Led6 => "W-LED-6", Alarm;
    /// `prev_boot_id` / `prev_last_seq` differ from the stream.
    Led7 => "W-LED-7", Alarm;
    /// The ledger's PCR0 allow-list differs from the recomputed one.
    Led8 => "W-LED-8", Alarm;
    /// An unpinned record key, or a second TLS SPKI for a PCR0.
    Led9 => "W-LED-9", Alarm;
    /// A box record refuted by the signed epoch roots, an unreadable claim, or a broken anchor-hash chain.
    Led12 => "W-LED-12", Alarm;
    /// A leaf tag in more than one epoch.
    Led13 => "W-LED-13", Alarm;
    /// Release log: a gap, a duplicate, or a bad signature.
    Rel1 => "W-REL-1", Alarm;
    /// An activation before 14 days.
    Rel2 => "W-REL-2", Alarm;
    /// A junk object (size, parse, canonical form, log id, checksum, marker, versions).
    Rel3 => "W-REL-3", Alarm;
    /// Equivocation.
    Rel4 => "W-REL-4", High;
    /// Another no-op (`NoSuchRelease`, PCR mismatch, malformed scope, bad key set).
    Rel5 => "W-REL-5", Alarm;
    /// A `dev_passed` that is not all green: failed, skipped or not-run tests.
    Rel6 => "W-REL-6", Alarm;
    /// A malformed `dev_passed`.
    Rel7 => "W-REL-7", Alarm;
    /// The live box release's signed box config fails the box-config rule:
    /// off the dev-only log, aws.roots_pem other than exactly Amazon Root CA 1-4, a non-AWS attestation
    /// root, or any other refusal of pb-releaselog's shared rule.
    Rel8 => "W-REL-8", Alarm;
    /// The next log entry is signed by a key in force but this watcher cannot read it: a newer format of
    /// a one-signature kind (update the watcher), or a misused key (investigate). Never junk.
    Rel9 => "W-REL-9", Alarm;
    /// A stray or extra file under `sealed/<pcr0>/`.
    Box2 => "W-BOX-2", Alarm;
}

/// One alarm. `subject` names what it is about (an event id, a nonce, a request id). `detail` is for
/// people and is never parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alarm {
    pub id: AlarmId,
    pub subject: String,
    pub detail: String,
    /// Set for HALT alarms: what the off switch covers.
    pub halt: Option<HaltScope>,
}

impl fmt::Display for Alarm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {:?} {}: {}",
            self.id.code(),
            self.id.action(),
            self.subject,
            self.detail
        )?;
        if let Some(h) = &self.halt {
            write!(f, " [halt {h:?}]")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every id here is a row of ALARMS.md with the same action, and every ALARMS.md row is here.
    #[test]
    fn ids_match_alarms_md() {
        let md = include_str!("../ALARMS.md");
        let mut rows = Vec::new();
        for line in md.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            if cells.len() > 3 && cells[1].starts_with("W-") {
                rows.push((cells[1].to_string(), cells[3].to_string()));
            }
        }
        let ours: Vec<(String, String)> = AlarmId::ALL
            .iter()
            .map(|a| {
                (
                    a.code().to_string(),
                    format!("{:?}", a.action()).to_uppercase(),
                )
            })
            .collect();
        assert_eq!(ours, rows);
    }
}
