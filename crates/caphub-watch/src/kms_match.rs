//! Every KMS use in AWS's log against the box's `KmsCall` records (ALARMS.md W-KMS-1..6; FORMATS §16,
//! §61.1, §61.10–61.12; SPEC-WAT-6/7/15).
//!
//! Pure: [`check`] takes the deduplicated CloudTrail events, the box records, the key catalog and the
//! clocks, and returns alarms plus the events still waiting for their grace period. It does no I/O.
//!
//! Rules:
//! - Only matched operations (FORMATS §61.10) on keys in the watched box accounts are judged.
//! - Events by the key-admin role are left to the W-AWS checks. Every other principal must be a box-role
//!   session, or the event is unmatched (box-role misuse halts `All`).
//! - An event matches a record by `aws_request_id`. Otherwise it matches by `client_nonce`, and only a
//!   lost-answer record (empty request id) qualifies; that match must agree on operation, key and time
//!   (±window, FORMATS §61.11). Each record matches at most one event.
//! - An unmatched event halts only once it is at least `settle_ms` old **and** the ledger's contiguous
//!   head is past event + window (ALARMS.md, matching window). Until then it is pending.

use crate::alarm::{Alarm, AlarmId, HaltScope};
use crate::records::{KeyCatalog, KeyClass, KmsCallRec, SentRec};
use crate::trail::{is_matched_kms_op, TrailEvent};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Account ids whose KMS events are judged (the signing account).
    pub box_accounts: Vec<String>,
    /// The box role's ARN (`arn:aws:iam::<acct>:role/<name>`). Its sessions appear in CloudTrail as
    /// `arn:aws:sts::<acct>:assumed-role/<name>/<session>`.
    pub box_role_arns: Vec<String>,
    /// The key-admin role ARN(s); their events are W-AWS matters, not matched here.
    pub key_admin_role_arns: Vec<String>,
    /// The door EC2 instance role(s) (FORMATS §63): allowed ONLY `GenerateDataKey`/`Decrypt` on a
    /// sealing key with a Recipient attestation; anything else by it halts `All`.
    pub door_role_arns: Vec<String>,
    /// ±window between a record's `at` and the event's `eventTime` (5 min).
    pub window_ms: i64,
    /// How long an unmatched event may wait for its record (30 min).
    pub settle_ms: i64,
    /// When the ledger the box writes its records to began (Unix ms; watch-config
    /// `ledger_began_ms`). Box and door events before it are not matched to records: their records
    /// are in an earlier ledger. They are listed in `Report::before_ledger`, never passed.
    /// Principal checks (W-KMS-1 "neither the box role nor key-admin", the door rule) and W-KMS-2
    /// need no ledger and still apply to them.
    pub ledger_began_ms: Option<i64>,
    /// FORMATS §71.142 (B)+(ii), staging: watch-config `sealing_key_pins`. A non-key-admin's
    /// successful `CreateKey` of a pinned key whose policy JCS hash equals the pin, and its
    /// `CreateAlias alias/pb/sealing/<pcr0>` of a pinned PCR0 to that PCR0's pinned key, are not
    /// W-KMS-1: `caphub_watch::sealing` judges them (a mismatch HALTs there).
    pub sealing_pins: Vec<crate::sealing::SealingPin>,
    /// FORMATS §71.154 (+ amendment 75e2345): switch-edge calls by the old box. Each entry is one
    /// VERIFIED record of a switched-off PCR0 that read_ledger dropped (W-LED-9), with the window
    /// [off_switch visible, end) its call may fall in by CloudTrail time; `end` as
    /// watch_kms::switch_edges computes it (another version took over, a re-activation, or a
    /// PutKeyPolicy removing the old PCR0). A box event that nothing else explains, whose request
    /// id and op match an unused entry and whose eventTime lies in its window, is an Alarm (never
    /// a silent pass), not a W-KMS-1 HALT. Anything else (no matching record, e.g. a lost answer;
    /// outside the window) HALTs as before.
    pub switch_edges: Vec<SwitchEdge>,
}

/// One §71.154 allowance: see `Config::switch_edges`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchEdge {
    pub pcr0: String,
    pub aws_request_id: String,
    pub op: String,
    /// The old PCR0's period end (its off_switch, S3-visible ms).
    pub from_ms: i64,
    /// The earliest of another version's first verified record from the close on, the old
    /// version's re-activation, and the narrowing PutKeyPolicy (see watch_kms::switch_edges).
    pub until_ms: i64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            box_accounts: vec![],
            box_role_arns: vec![],
            key_admin_role_arns: vec![],
            door_role_arns: vec![],
            window_ms: 5 * 60_000,
            settle_ms: 30 * 60_000,
            ledger_began_ms: None,
            sealing_pins: vec![],
            switch_edges: vec![],
        }
    }
}

/// The clocks the decision needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clocks {
    /// The watcher's own time (Unix ms).
    pub now_ms: i64,
    /// `at` of the newest record in the box's contiguous head (all records up to it are known),
    /// computed **only from records with `arrival < settled_below`** (pb-ledger's watermark, FORMATS §62:
    /// nothing more will ever appear below it; aborted arrivals leave gaps, so not every number below
    /// exists). A record that is visible but above the watermark must not advance this clock, or a
    /// slower concurrent ingest could still add the matching `KmsCall` after the halt was decided.
    pub ledger_head_at_ms: i64,
    /// CloudTrail has been delivered completely up to this event time (the latest delivered file
    /// boundary, less delivery slack). Used for W-KMS-6.
    pub trail_complete_until_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub alarms: Vec<Alarm>,
    /// Unmatched events still inside their grace period (event ids).
    pub pending: Vec<String>,
    /// Events matched to a record.
    pub matched: usize,
    /// Box and door events before `Config::ledger_began_ms` (event ids): not matched, a coverage gap.
    pub before_ledger: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Principal {
    Box,
    KeyAdmin,
    Door,
    Other,
}

/// `arn:aws:iam::<acct>:role/<path/>name` → the assumed-role prefix `arn:aws:sts::<acct>:assumed-role/<name>/`.
pub(crate) fn assumed_role_prefix(role_arn: &str) -> Option<String> {
    let (head, role) = role_arn.split_once(":role/")?;
    let acct = head.strip_prefix("arn:aws:iam::")?;
    let name = role.rsplit('/').next()?;
    (!acct.is_empty() && !name.is_empty())
        .then(|| format!("arn:aws:sts::{acct}:assumed-role/{name}/"))
}

/// Whether CloudTrail names the box role as the event's caller.
pub fn is_box_call(cfg: &Config, e: &TrailEvent) -> bool {
    classify(cfg, e) == Principal::Box
}

fn classify(cfg: &Config, e: &TrailEvent) -> Principal {
    let Some(p) = e.principal_arn.as_deref() else {
        return Principal::Other;
    };
    let is = |roles: &[String]| {
        roles
            .iter()
            .any(|r| r == p || assumed_role_prefix(r).is_some_and(|pre| p.starts_with(&pre)))
    };
    if is(&cfg.box_role_arns) {
        Principal::Box
    } else if is(&cfg.key_admin_role_arns) {
        Principal::KeyAdmin
    } else if is(&cfg.door_role_arns) {
        Principal::Door
    } else {
        Principal::Other
    }
}

fn account_of_arn(arn: &str) -> Option<&str> {
    arn.split(':').nth(4).filter(|a| !a.is_empty())
}

/// Is this event about a watched box account? The key's account, else the caller's.
/// FORMATS §71.142 (A), fail-closed: true only when the event names at least one key, every key
/// it names is provably NOT a box key, and none is unresolvable. Keys compare by key id (an ARN's
/// `:key/<id>` or a bare id); an alias (or alias ARN) cannot be resolved here, so it counts as
/// "maybe a box key" unless the event also names a resolved key ARN (CloudTrail's `resources`
/// for a call that reached the key). ReEncrypt's source and destination are both checked.
fn only_non_box_keys(catalog: &KeyCatalog, e: &TrailEvent) -> bool {
    let id_of = |r: &str| -> Option<String> {
        if let Some((_, id)) = r.split_once(":key/") {
            Some(id.to_string())
        } else if r.starts_with("alias/") || r.contains(":alias/") {
            None
        } else {
            Some(r.to_string())
        }
    };
    let box_ids: BTreeSet<String> = catalog.keys.keys().filter_map(|a| id_of(a)).collect();
    let mut resolved_arn = false;
    for r in &e.key_refs {
        match id_of(r) {
            Some(id) if box_ids.contains(&id) || id.is_empty() => return false,
            Some(_) => resolved_arn |= r.contains(":key/"),
            // ReEncrypt names two keys: an alias on either side may be the unresolved one.
            None if e.event_name.starts_with("ReEncrypt") => return false,
            None => {}
        }
    }
    resolved_arn
}

/// FORMATS §71.142 (ii): exactly the pinned staging sealing key's creation (policy JCS hash equal
/// to the pin) or its sealing alias (pinned PCR0 to its pinned key). Anything else is W-KMS-1.
fn pinned_sealing_setup(cfg: &Config, e: &TrailEvent) -> bool {
    let id = |k: &str| k.rsplit_once(":key/").map_or(k, |(_, i)| i).to_string();
    match e.event_name.as_str() {
        "CreateKey" => e.created_key_arn.as_deref().is_some_and(|arn| {
            cfg.sealing_pins.iter().any(|p| {
                p.key_id == id(arn)
                    && e.created_policy_jcs_sha256.as_deref() == Some(p.policy_jcs_sha256.as_str())
            })
        }),
        "CreateAlias" => match (e.alias_name.as_deref(), e.alias_target.as_deref()) {
            (Some(name), Some(target)) => cfg
                .sealing_pins
                .iter()
                .any(|p| name == format!("alias/pb/sealing/{}", p.pcr0) && id(target) == p.key_id),
            _ => false,
        },
        _ => false,
    }
}

fn in_box_accounts(cfg: &Config, e: &TrailEvent) -> bool {
    let acct = e
        .key_arn
        .as_deref()
        .and_then(account_of_arn)
        .or(e.account_id.as_deref());
    acct.is_some_and(|a| cfg.box_accounts.iter().any(|b| b == a))
}

/// What an off switch for this event covers (ALARMS.md "HALT scope").
pub fn halt_scope(catalog: &KeyCatalog, e: &TrailEvent) -> HaltScope {
    if e.event_name == "CreateKey" {
        return HaltScope::All;
    }
    let ctx = |k: &str| e.encryption_context.get(k).cloned();
    match e.key_arn.as_deref().and_then(|a| catalog.class(a)) {
        Some(KeyClass::Exchange { key_ref }) => HaltScope::Account(key_ref.clone()),
        Some(KeyClass::Passphrase) => ctx("pb:key_ref")
            .map(HaltScope::Account)
            .unwrap_or(HaltScope::All),
        Some(KeyClass::RuleBook { tenant }) => HaltScope::Tenant(tenant.clone()),
        Some(KeyClass::RuleBookShared) => HaltScope::All,
        Some(KeyClass::Sealing) => ctx("pb:pcr0")
            .map(HaltScope::BoxVersion)
            .unwrap_or(HaltScope::All),
        None => HaltScope::All,
    }
}

/// Does a nonce-only match agree on the key (FORMATS §61.11)?
fn key_agrees(catalog: &KeyCatalog, rec: &KmsCallRec, e: &TrailEvent) -> bool {
    if e.event_name == "CreateKey" {
        return true; // no key exists before the call
    }
    let Some(arn) = e.key_arn.as_deref() else {
        return false;
    };
    if let Some(k) = &rec.kms_key_arn {
        return k == arn;
    }
    match (catalog.class(arn), rec.key_ref.as_deref()) {
        (Some(KeyClass::Exchange { key_ref }), Some(r)) => key_ref == r,
        (Some(KeyClass::Passphrase), Some(r)) => {
            e.encryption_context.get("pb:key_ref").map(String::as_str) == Some(r)
        }
        (
            Some(
                KeyClass::Passphrase
                | KeyClass::RuleBook { .. }
                | KeyClass::RuleBookShared
                | KeyClass::Sealing,
            ),
            None,
        ) => true,
        _ => false,
    }
}

fn alarm(
    id: AlarmId,
    subject: impl Into<String>,
    detail: impl Into<String>,
    halt: Option<HaltScope>,
) -> Alarm {
    Alarm {
        id,
        subject: subject.into(),
        detail: detail.into(),
        halt,
    }
}

/// Run the KMS checks.
pub fn check(
    cfg: &Config,
    catalog: &KeyCatalog,
    events: &[TrailEvent],
    records: &[KmsCallRec],
    sent: &[SentRec],
    clocks: Clocks,
) -> Report {
    let mut r = Report::default();

    // W-KMS-2 on the record side: one nonce in two records.
    let mut rec_by_nonce: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, rec) in records.iter().enumerate() {
        rec_by_nonce
            .entry(rec.client_nonce.as_str())
            .or_default()
            .push(i);
    }
    for (n, idx) in &rec_by_nonce {
        if idx.len() > 1 {
            r.alarms.push(alarm(
                AlarmId::Kms2,
                format!("nonce {n}"),
                format!("{} box records carry the same client nonce", idx.len()),
                Some(HaltScope::All),
            ));
        }
    }
    let mut rec_by_rid: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, rec) in records.iter().enumerate() {
        if rec.answered() {
            rec_by_rid.insert(rec.aws_request_id.as_str(), i);
        }
    }

    let judged: Vec<&TrailEvent> = events
        .iter()
        .filter(|e| e.is_kms() && is_matched_kms_op(&e.event_name) && in_box_accounts(cfg, e))
        .collect();

    // W-KMS-2 on the event side: one nonce in two events (distinct event ids). Only SUCCESSFUL calls
    // by the box or the door count: a refused call, or any call by someone else, can carry any
    // User-Agent, so counting it would let an outsider force a HALT (security review).
    let mut ev_by_nonce: BTreeMap<String, Vec<&TrailEvent>> = BTreeMap::new();
    for e in judged.iter().filter(|e| {
        e.error_code.is_none() && matches!(classify(cfg, e), Principal::Box | Principal::Door)
    }) {
        if let Some(n) = e.nonce() {
            ev_by_nonce.entry(n).or_default().push(e);
        }
    }
    for (n, evs) in &ev_by_nonce {
        if evs.len() > 1 {
            r.alarms.push(alarm(
                AlarmId::Kms2,
                format!("nonce {n}"),
                format!(
                    "{} CloudTrail events carry the same client nonce",
                    evs.len()
                ),
                Some(halt_scope(catalog, evs[0])),
            ));
        }
    }

    let mut used = vec![false; records.len()];
    let mut edge_used = vec![false; cfg.switch_edges.len()];
    for e in judged {
        match classify(cfg, e) {
            Principal::KeyAdmin => continue, // W-AWS checks
            Principal::Box | Principal::Door | Principal::Other => {}
        }
        let principal = classify(cfg, e);
        let settled = clocks.now_ms >= e.event_time_ms.saturating_add(cfg.settle_ms)
            && clocks.ledger_head_at_ms >= e.event_time_ms.saturating_add(cfg.window_ms);
        let unmatched = |r: &mut Report, id: AlarmId, why: String, scope: HaltScope| {
            if settled {
                r.alarms
                    .push(alarm(id, format!("event {}", e.event_id), why, Some(scope)));
            } else {
                r.pending.push(e.event_id.clone());
            }
        };
        if principal == Principal::Other
            && crate::trail::is_data_plane_kms_op(&e.event_name)
            && only_non_box_keys(catalog, e)
        {
            // FORMATS §71.142 (A): on a shared account, a non-box principal using a key that is not
            // a box key (Identity Center's CMK, alias/aws/ebs) is not the box's business. Using a
            // box key, and managing any key, still HALTs below.
            continue;
        }
        if principal == Principal::Other && e.error_code.is_none() && pinned_sealing_setup(cfg, e) {
            continue;
        }
        if principal == Principal::Other {
            // No box record can ever explain it, so it never waits for the ledger (security review:
            // a stalled box must not hold the HALT off). A refused call used nothing: alarm only, or
            // an outsider's denied calls could halt the service.
            let who = e.principal_arn.as_deref().unwrap_or("(none)");
            let refused = e.error_code.is_some();
            r.alarms.push(alarm(
                AlarmId::Kms1,
                format!("event {}", e.event_id),
                format!(
                    "{} on a box-account key by a principal that is neither the box role nor key-admin: {who} (error: {})",
                    e.event_name,
                    e.error_code.as_deref().unwrap_or("none")
                ),
                (!refused).then_some(HaltScope::All),
            ));
            continue;
        }
        if principal == Principal::Door {
            // FORMATS §63: the door's instance role may only unseal/seal the box keys, attested.
            let allowed = matches!(e.event_name.as_str(), "GenerateDataKey" | "Decrypt")
                && e.recipient_attested
                && e.key_arn.as_deref().and_then(|k| catalog.class(k)) == Some(&KeyClass::Sealing);
            if !allowed {
                // No box record can explain it: act now, without waiting for the ledger. A refused
                // call used nothing: alarm only (security review).
                let refused = e.error_code.is_some();
                r.alarms.push(alarm(
                    AlarmId::Kms1,
                    format!("event {}", e.event_id),
                    format!(
                        "door role used {} on {} (recipient attested: {}); it may only GenerateDataKey/Decrypt a sealing key with Recipient",
                        e.event_name,
                        e.key_arn.as_deref().unwrap_or("(no key)"),
                        e.recipient_attested
                    ),
                    (!refused).then_some(HaltScope::All),
                ));
                continue;
            }
        }

        // Before the ledger began, the matching record is in an earlier ledger: not judged here,
        // listed as a coverage gap (never a pass). An event exactly at the boundary is judged.
        if cfg.ledger_began_ms.is_some_and(|b| e.event_time_ms < b) {
            r.before_ledger.push(e.event_id.clone());
            continue;
        }

        // 1. By request id.
        if let Some(&i) = e.request_id.as_deref().and_then(|rid| rec_by_rid.get(rid)) {
            let rec = &records[i];
            // A switched-off version's record explains only events from before its switch-off,
            // by the event's own AWS time (security review: request ids carry no time bound).
            let in_life = rec.in_life(e.event_time_ms);
            if !used[i] && rec.op == e.event_name && in_life {
                used[i] = true;
                r.matched += 1;
                continue;
            }
            unmatched(
                &mut r,
                AlarmId::Kms1,
                format!(
                    "request id {} names a record for {} (already used: {}; of a version switched off before the call: {})",
                    rec.aws_request_id, rec.op, used[i], !in_life
                ),
                halt_scope(catalog, e),
            );
            continue;
        }

        // 2. By nonce: only a lost-answer record, and it must agree (FORMATS §61.11).
        let nonce = e.nonce();
        let cand = nonce
            .as_deref()
            .and_then(|n| rec_by_nonce.get(n))
            .and_then(|idx| (idx.len() == 1).then_some(idx[0]));
        if let Some(i) = cand {
            let rec = &records[i];
            let in_window = rec.at_ms.abs_diff(e.event_time_ms) <= cfg.window_ms.unsigned_abs();
            let agrees = !rec.answered()
                && !used[i]
                && rec.op == e.event_name
                && in_window
                && rec.in_life(e.event_time_ms)
                && key_agrees(catalog, rec, e);
            if agrees {
                used[i] = true;
                r.matched += 1;
                // W-KMS-5: a CreateKey whose answer was lost made a key no record knows.
                if e.event_name == "CreateKey" {
                    if let Some(new) = &e.created_key_arn {
                        if catalog.class(new).is_none() {
                            r.alarms.push(alarm(
                                AlarmId::Kms5,
                                format!("key {new}"),
                                format!("orphan CreateKey (nonce {}); key-admin deletes it (FORMATS §52.4)", rec.client_nonce),
                                None,
                            ));
                        }
                    }
                }
                continue;
            }
            unmatched(
                &mut r,
                AlarmId::Kms3,
                format!(
                    "nonce {} matches record {}#{} but disagrees (answered: {}, op {} vs {}, Δt {} ms, key agrees: {})",
                    rec.client_nonce,
                    rec.boot_id,
                    rec.seq,
                    rec.answered(),
                    rec.op,
                    e.event_name,
                    rec.at_ms - e.event_time_ms,
                    key_agrees(catalog, rec, e)
                ),
                halt_scope(catalog, e),
            );
            continue;
        }

        // FORMATS §71.154: a switch-edge call by the old box, attributed by request id to a
        // verified (dropped) record of the switched-off PCR0, inside its window by CloudTrail time.
        // Decided only once settled (else pending, as below): the successor's first record, which
        // may close the window, must have had time to reach the ledger.
        let edge = (settled && principal == Principal::Box)
            .then_some(())
            .and(e.request_id.as_deref())
            .and_then(|rid| {
                cfg.switch_edges.iter().enumerate().position(|(j, s)| {
                    !edge_used[j]
                        && s.aws_request_id == rid
                        && s.op == e.event_name
                        && s.from_ms <= e.event_time_ms
                        && e.event_time_ms < s.until_ms
                })
            });
        if let Some(j) = edge {
            edge_used[j] = true;
            let s = &cfg.switch_edges[j];
            r.alarms.push(alarm(
                AlarmId::Kms1Edge,
                format!("event {}", e.event_id),
                format!(
                    "{} (request id {}) by switched-off box version {} after its off_switch and before its successor took over: switch-edge call (FORMATS §71.154), not a HALT; its record stays dropped (W-LED-9)",
                    e.event_name, s.aws_request_id, s.pcr0
                ),
                None,
            ));
            continue;
        }

        // 3. Nothing matches.
        unmatched(
            &mut r,
            AlarmId::Kms1,
            format!(
                "{} (request id {}, nonce {}) has no box record",
                e.event_name,
                e.request_id.as_deref().unwrap_or("-"),
                nonce.as_deref().unwrap_or("-")
            ),
            halt_scope(catalog, e),
        );
    }

    // W-KMS-6: an answered record CloudTrail never logged (only once the trail is complete past it).
    for (i, rec) in records.iter().enumerate() {
        if rec.answered()
            && !used[i]
            && is_matched_kms_op(&rec.op)
            && clocks.trail_complete_until_ms >= rec.at_ms.saturating_add(cfg.settle_ms)
        {
            r.alarms.push(alarm(
                AlarmId::Kms6,
                format!("request id {}", rec.aws_request_id),
                format!(
                    "record {}#{} ({}) has no CloudTrail event",
                    rec.boot_id, rec.seq, rec.op
                ),
                None,
            ));
        }
    }

    // W-KMS-4: a `sent` whose Sign/GenerateMac records all lost their answers (or that has none).
    let mut signing: BTreeMap<&str, Vec<&KmsCallRec>> = BTreeMap::new();
    // Records of switched-off versions are left out: one back-dated "answered" Sign could
    // otherwise silence W-KMS-4 for any order (security review). Leaving them out only adds
    // alarms. (A closed period has valid_until_ms; an open period of a version switched off and
    // back on counts as live here, as its key is live again.)
    for rec in records.iter().filter(|r| r.valid_until_ms.is_none()) {
        if let Some(o) = rec.order_request_id.as_deref() {
            if rec.op == "Sign" || rec.op == "GenerateMac" {
                signing.entry(o).or_default().push(rec);
            }
        }
    }
    let mut seen_orders = BTreeSet::new();
    for s in sent {
        if !seen_orders.insert(s.order_request_id.as_str()) {
            continue;
        }
        let recs = signing
            .get(s.order_request_id.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if recs.iter().all(|rec| !rec.answered()) {
            r.alarms.push(alarm(
                AlarmId::Kms4,
                format!("order {}", s.order_request_id),
                format!(
                    "sent, but its {} signing record(s) all lost their answers: no signature can have come back",
                    recs.len()
                ),
                None,
            ));
        }
    }

    r.alarms
        .sort_by(|a, b| (a.id, &a.subject).cmp(&(b.id, &b.subject)));
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const ACCT: &str = "111122223333";
    const BOX: &str = "arn:aws:sts::111122223333:assumed-role/pb-box/s1";
    const ADMIN: &str = "arn:aws:sts::111122223333:assumed-role/pb-key-admin/alice";
    const EX: &str = "arn:aws:kms:eu-central-1:111122223333:key/ex1";
    const SEAL: &str = "arn:aws:kms:eu-central-1:111122223333:key/seal";
    const PASS: &str = "arn:aws:kms:eu-central-1:111122223333:key/pass";
    const RB: &str = "arn:aws:kms:eu-central-1:111122223333:key/rb";
    const T0: i64 = 1_796_637_600_000;
    const MIN: i64 = 60_000;

    fn cfg() -> Config {
        Config {
            box_accounts: vec![ACCT.into()],
            box_role_arns: vec![format!("arn:aws:iam::{ACCT}:role/pb-box")],
            key_admin_role_arns: vec![format!("arn:aws:iam::{ACCT}:role/pb-key-admin")],
            door_role_arns: vec![format!("arn:aws:iam::{ACCT}:role/pb-door")],
            ..Config::default()
        }
    }

    fn catalog() -> KeyCatalog {
        KeyCatalog {
            keys: BTreeMap::from([
                (
                    EX.into(),
                    KeyClass::Exchange {
                        key_ref: "kr1".into(),
                    },
                ),
                (SEAL.into(), KeyClass::Sealing),
                (PASS.into(), KeyClass::Passphrase),
                (
                    RB.into(),
                    KeyClass::RuleBook {
                        tenant: "t1".into(),
                    },
                ),
            ]),
        }
    }

    fn nonce(n: u8) -> String {
        format!("{:032x}", n)
    }

    fn ev(
        id: &str,
        op: &str,
        key: Option<&str>,
        rid: Option<&str>,
        n: Option<u8>,
        t: i64,
    ) -> TrailEvent {
        TrailEvent {
            event_id: id.into(),
            event_time_ms: t,
            event_source: "kms.amazonaws.com".into(),
            event_name: op.into(),
            request_id: rid.map(Into::into),
            user_agent: n.map(|n| format!("caphub-box-aws/0.1 nonce/{}", nonce(n))),
            principal_arn: Some(BOX.into()),
            access_key_id: Some("ASIAX".into()),
            account_id: Some(ACCT.into()),
            key_arn: key.map(Into::into),
            key_refs: key.map(|k| vec![k.to_string()]).unwrap_or_default(),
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

    fn rec(seq: u64, op: &str, key_ref: Option<&str>, rid: &str, n: u8, t: i64) -> KmsCallRec {
        KmsCallRec {
            stream: "box".into(),
            boot_id: "b1".into(),
            seq,
            at_ms: t,
            op: op.into(),
            key_ref: key_ref.map(Into::into),
            aws_request_id: rid.into(),
            client_nonce: nonce(n),
            order_request_id: None,
            statement_hash: None,
            valid_from_ms: None,
            valid_until_ms: None,
            kms_key_arn: None,
        }
    }

    /// Everything settled and the trail complete: decisions are final.
    fn late() -> Clocks {
        Clocks {
            now_ms: T0 + 120 * MIN,
            ledger_head_at_ms: T0 + 120 * MIN,
            trail_complete_until_ms: T0 + 120 * MIN,
        }
    }

    fn ids(r: &Report) -> Vec<(AlarmId, Option<HaltScope>)> {
        r.alarms.iter().map(|a| (a.id, a.halt.clone())).collect()
    }

    // W-KMS-1 negative: request-id and lost-answer nonce matches leave no alarm.
    #[test]
    fn matches_by_request_id_and_by_nonce() {
        let events = [
            ev("e1", "Sign", Some(EX), Some("rid-1"), Some(1), T0),
            ev("e2", "Sign", Some(EX), Some("rid-2"), Some(2), T0 + MIN),
        ];
        let records = [
            rec(1, "Sign", Some("kr1"), "rid-1", 1, T0),
            rec(2, "Sign", Some("kr1"), "", 2, T0 + MIN + 2_000),
        ];
        let r = check(&cfg(), &catalog(), &events, &records, &[], late());
        assert_eq!(
            (r.matched, r.alarms.len(), r.pending.len()),
            (2, 0, 0),
            "{:?}",
            r.alarms
        );
    }

    /// Security review: a record of a switched-off version (valid_until_ms set) explains only
    /// events whose own time is before its switch-off, by request id AND by nonce; later ones are
    /// W-KMS-1 HALT, whatever the record's (box-set) `at` says.
    #[test]
    fn a_switched_off_versions_record_explains_nothing_after_its_switch_off() {
        let off = T0 + MIN;
        let old = |mut r: KmsCallRec| {
            r.valid_until_ms = Some(off);
            r
        };
        // Before the switch-off: both paths match.
        let events = [
            ev("e1", "Sign", Some(EX), Some("rid-1"), Some(1), T0),
            ev("e2", "Sign", Some(EX), Some("rid-2"), Some(2), T0 + 30_000),
        ];
        let records = [
            old(rec(1, "Sign", Some("kr1"), "rid-1", 1, T0)),
            old(rec(2, "Sign", Some("kr1"), "", 2, T0 + 30_000)),
        ];
        let r = check(&cfg(), &catalog(), &events, &records, &[], late());
        assert_eq!((r.matched, r.alarms.len()), (2, 0), "{:?}", r.alarms);
        // At or after it: a back-dated record (at inside the old period) explains neither.
        let events = [
            ev("e1", "Sign", Some(EX), Some("rid-1"), Some(1), off),
            ev("e2", "Sign", Some(EX), Some("rid-2"), Some(2), off + 30_000),
        ];
        let records = [
            old(rec(1, "Sign", Some("kr1"), "rid-1", 1, T0)),
            old(rec(2, "Sign", Some("kr1"), "", 2, off - 1)),
        ];
        let r = check(&cfg(), &catalog(), &events, &records, &[], late());
        assert_eq!(r.matched, 0);
        // Both events HALT (exchange key: its account): W-KMS-1 by request id, W-KMS-3 by nonce.
        let kr1 = Some(HaltScope::Account("kr1".into()));
        let halts: Vec<_> = ids(&r).into_iter().filter(|(_, h)| h.is_some()).collect();
        assert_eq!(
            halts,
            [(AlarmId::Kms1, kr1.clone()), (AlarmId::Kms3, kr1)],
            "{:?}",
            r.alarms
        );
        assert!(r.alarms[0]
            .detail
            .contains("switched off before the call: true"));
        // Lower bound too (security review): a record of the period [T0+2m, T0+3m) explains no
        // event from before it, e.g. from an off gap, by request id or nonce.
        let gap = |mut r: KmsCallRec| {
            r.valid_from_ms = Some(T0 + 2 * MIN);
            r.valid_until_ms = Some(T0 + 3 * MIN);
            r
        };
        let events = [
            ev("e1", "Sign", Some(EX), Some("rid-1"), Some(1), T0 + 90_000),
            ev(
                "e2",
                "Sign",
                Some(EX),
                Some("rid-2"),
                Some(2),
                T0 + 2 * MIN + 10_000,
            ),
        ];
        let records = [
            gap(rec(1, "Sign", Some("kr1"), "rid-1", 1, T0 + 2 * MIN + 1)),
            gap(rec(
                2,
                "Sign",
                Some("kr1"),
                "rid-2",
                2,
                T0 + 2 * MIN + 10_000,
            )),
        ];
        let r = check(&cfg(), &catalog(), &events, &records, &[], late());
        assert_eq!(r.matched, 1, "{:?}", r.alarms);
        assert!(r
            .alarms
            .iter()
            .any(|a| a.subject == "event e1" && a.halt.is_some()));
        // W-KMS-4: an answered Sign of a switched-off version never counts for a sent order.
        let mut s = old(rec(3, "Sign", Some("kr1"), "rid-3", 3, T0));
        s.order_request_id = Some("o1".into());
        let sent = [SentRec {
            order_request_id: "o1".into(),
            at_ms: T0,
        }];
        let r = check(
            &cfg(),
            &catalog(),
            &[],
            &[s],
            &sent,
            Clocks {
                trail_complete_until_ms: 0,
                ..late()
            },
        );
        assert_eq!(r.alarms.len(), 1, "{:?}", r.alarms);
        assert_eq!(r.alarms[0].id, AlarmId::Kms4);
    }

    // Test review: the ±5 min time agreement is inclusive at both ends for a nonce-only match.
    #[test]
    fn window_boundary_inclusive() {
        for dt in [5 * MIN, -5 * MIN] {
            let events = [ev("e1", "Sign", Some(EX), Some("rid-1"), Some(1), T0)];
            let records = [rec(1, "Sign", Some("kr1"), "", 1, T0 + dt)];
            let r = check(&cfg(), &catalog(), &events, &records, &[], late());
            assert_eq!((r.matched, r.alarms.len()), (1, 0), "{dt}: {:?}", r.alarms);
        }
    }

    // W-KMS-1 + the matching window: an unmatched event halts only after 30 min AND the ledger head past t + 5 min.
    #[test]
    fn unmatched_waits_for_settle_and_ledger_head() {
        let events = [ev("e1", "Sign", Some(EX), Some("rid-9"), Some(9), T0)];
        let at = |now: i64, head: i64| Clocks {
            now_ms: now,
            ledger_head_at_ms: head,
            trail_complete_until_ms: now,
        };
        for (now, head, halts) in [
            (T0 + 29 * MIN, T0 + 29 * MIN, false), // too early
            (T0 + 30 * MIN, T0 + 4 * MIN, false),  // ledger lagging
            (T0 + 30 * MIN, T0 + 5 * MIN, true),
        ] {
            let r = check(&cfg(), &catalog(), &events, &[], &[], at(now, head));
            if halts {
                assert_eq!(
                    ids(&r),
                    [(AlarmId::Kms1, Some(HaltScope::Account("kr1".into())))]
                );
                assert!(r.pending.is_empty());
            } else {
                assert!(r.alarms.is_empty(), "{now} {head}");
                assert_eq!(r.pending, ["e1"]);
            }
        }
    }

    // §61.11: a nonce-only match must agree on answered-ness, op, key and time; otherwise W-KMS-3 (HALT).
    #[test]
    fn nonce_match_must_agree() {
        let e = ev("e1", "Sign", Some(EX), Some("rid-x"), Some(3), T0);
        let cases = [
            (
                rec(1, "Sign", Some("kr1"), "rid-other", 3, T0),
                "answered record",
            ),
            (rec(1, "GenerateMac", Some("kr1"), "", 3, T0), "op"),
            (rec(1, "Sign", Some("kr1"), "", 3, T0 + 6 * MIN), "time"),
            (rec(1, "Sign", Some("kr2"), "", 3, T0), "key_ref"),
            (
                rec(1, "Sign", None, "", 3, T0),
                "exchange key without key_ref",
            ),
        ];
        for (record, why) in cases {
            let r = check(
                &cfg(),
                &catalog(),
                std::slice::from_ref(&e),
                &[record],
                &[],
                late(),
            );
            assert!(
                ids(&r).contains(&(AlarmId::Kms3, Some(HaltScope::Account("kr1".into())))),
                "{why}: {:?}",
                r.alarms
            );
        }
        // An event with no nonce and an unknown request id is plain W-KMS-1.
        let mut no_nonce = e.clone();
        no_nonce.user_agent = Some("aws-cli/2".into());
        let r = check(
            &cfg(),
            &catalog(),
            &[no_nonce],
            &[rec(1, "Sign", Some("kr1"), "", 3, T0)],
            &[],
            late(),
        );
        assert_eq!(r.alarms[0].id, AlarmId::Kms1);
    }

    // W-KMS-2: one nonce in two events, or in two records, halts.
    #[test]
    fn duplicate_nonces() {
        let events = [
            ev("e1", "Sign", Some(EX), Some("r1"), Some(4), T0),
            ev("e2", "Sign", Some(EX), Some("r2"), Some(4), T0),
        ];
        let records = [
            rec(1, "Sign", Some("kr1"), "r1", 4, T0),
            rec(2, "Sign", Some("kr1"), "r2", 5, T0),
        ];
        let r = check(&cfg(), &catalog(), &events, &records, &[], late());
        assert_eq!(
            ids(&r),
            [(AlarmId::Kms2, Some(HaltScope::Account("kr1".into())))]
        );
        let records = [
            rec(1, "Sign", Some("kr1"), "r1", 6, T0),
            rec(2, "Sign", Some("kr1"), "r2", 6, T0),
        ];
        let events = [
            ev("e1", "Sign", Some(EX), Some("r1"), Some(6), T0),
            ev("e2", "Sign", Some(EX), Some("r2"), Some(7), T0),
        ];
        let r = check(&cfg(), &catalog(), &events, &records, &[], late());
        assert!(
            ids(&r).contains(&(AlarmId::Kms2, Some(HaltScope::All))),
            "{:?}",
            r.alarms
        );
    }

    // A request id can explain only one event, and only for the same op.
    #[test]
    fn request_id_used_once_and_op_checked() {
        let records = [rec(1, "Sign", Some("kr1"), "r1", 1, T0)];
        let r = check(
            &cfg(),
            &catalog(),
            &[ev("e1", "GenerateMac", Some(EX), Some("r1"), None, T0)],
            &records,
            &[],
            late(),
        );
        assert_eq!(r.alarms[0].id, AlarmId::Kms1);
        let events = [
            ev("e1", "Sign", Some(EX), Some("r1"), None, T0),
            ev("e2", "Sign", Some(EX), Some("r1"), None, T0),
        ];
        let r = check(&cfg(), &catalog(), &events, &records, &[], late());
        assert_eq!((r.matched, r.alarms.len()), (1, 1));
    }

    // watch-config `ledger_began_ms`: a box event before the ledger began is not matched (its
    // record is in an earlier ledger) and is listed in before_ledger, never passed or halted. An
    // event exactly at the boundary is judged. Principal checks still apply before it: a
    // stranger's call and a door misuse before the boundary still HALT.
    #[test]
    fn ledger_began_bounds_matching_but_not_principal_checks() {
        let b = T0 + 10 * MIN;
        let c = Config {
            ledger_began_ms: Some(b),
            ..cfg()
        };
        let before = ev(
            "e1",
            "GenerateDataKey",
            Some(RB),
            Some("r1"),
            Some(1),
            b - 1,
        );
        let at = ev("e2", "GenerateDataKey", Some(RB), Some("r2"), Some(2), b);
        let r = check(
            &c,
            &catalog(),
            &[before.clone(), at.clone()],
            &[],
            &[],
            late(),
        );
        assert_eq!(r.before_ledger, ["e1"]);
        assert_eq!(
            ids(&r),
            [(AlarmId::Kms1, Some(HaltScope::Tenant("t1".into())))]
        );
        assert!(r.alarms[0].subject.contains("e2"), "{:?}", r.alarms);
        // The boundary event with its record: matched, nothing else.
        let ok = rec(1, "GenerateDataKey", Some("t1"), "r2", 2, b);
        let r = check(&c, &catalog(), &[before.clone(), at], &[ok], &[], late());
        assert_eq!(
            (r.matched, r.alarms.len(), r.before_ledger.len()),
            (1, 0, 1)
        );
        // Without the setting, the pre-ledger event is W-KMS-1 as before.
        let r = check(
            &cfg(),
            &catalog(),
            std::slice::from_ref(&before),
            &[],
            &[],
            late(),
        );
        assert_eq!(
            ids(&r),
            [(AlarmId::Kms1, Some(HaltScope::Tenant("t1".into())))]
        );
        assert!(r.before_ledger.is_empty());
        // A stranger's call and a door misuse before the boundary still HALT All.
        let mut stranger = ev("e3", "Decrypt", Some(PASS), Some("r3"), None, b - MIN);
        stranger.principal_arn = Some("arn:aws:sts::111122223333:assumed-role/other/x".into());
        let mut door = ev("e4", "Sign", Some(EX), Some("r4"), None, b - MIN);
        door.principal_arn = Some("arn:aws:sts::111122223333:assumed-role/pb-door/i-1".into());
        let r = check(&c, &catalog(), &[stranger, door], &[], &[], late());
        assert_eq!(
            ids(&r),
            [
                (AlarmId::Kms1, Some(HaltScope::All)),
                (AlarmId::Kms1, Some(HaltScope::All))
            ]
        );
        assert!(r.before_ledger.is_empty());
    }

    // FORMATS §71.142 (ii): the SSO admin's CreateKey of a pinned staging sealing key (policy JCS
    // hash = pin) and its sealing CreateAlias (pinned PCR0 → pinned key) are not W-KMS-1; a hash
    // mismatch, an alias to another key, an unpinned CreateKey or alias still HALT All.
    #[test]
    fn pinned_staging_sealing_setup_is_exempt_and_nothing_else() {
        let sso = "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_example-admin_x/alice";
        let pcr0 = "e2".repeat(48);
        let mut c = cfg();
        c.sealing_pins = vec![crate::sealing::SealingPin {
            pcr0: pcr0.clone(),
            key_id: "0e4db280".into(),
            policy_jcs_sha256: "e9".repeat(32),
        }];
        let key = |k: &str| format!("arn:aws:kms:eu-central-1:111122223333:key/{k}");
        let create = |id: &str, k: &str, h: Option<String>| {
            let mut e = ev(id, "CreateKey", Some(&key(k)), Some(id), None, T0);
            e.principal_arn = Some(sso.into());
            e.created_key_arn = Some(key(k));
            e.created_policy_jcs_sha256 = h;
            e
        };
        let alias = |id: &str, p: &str, target: &str| {
            let mut e = ev(id, "CreateAlias", Some(&key(target)), Some(id), None, T0);
            e.principal_arn = Some(sso.into());
            e.alias_name = Some(format!("alias/pb/sealing/{p}"));
            e.alias_target = Some(target.into());
            e
        };
        let ok = [
            create("e1", "0e4db280", Some("e9".repeat(32))),
            alias("e2", &pcr0, "0e4db280"),
            alias("e3", &pcr0, &key("0e4db280")),
        ];
        let r = check(&c, &catalog(), &ok, &[], &[], late());
        assert!(r.alarms.is_empty(), "{:?}", r.alarms);
        let bad = [
            create("f1", "0e4db280", Some("00".repeat(32))),
            create("f2", "0e4db280", None),
            alias("f3", &pcr0, "other"),
            create("f4", "unpinned", Some("e9".repeat(32))),
            alias("f5", &"76".repeat(48), "0e4db280"),
        ];
        let r = check(&c, &catalog(), &bad, &[], &[], late());
        assert_eq!(r.alarms.len(), 5, "{:?}", r.alarms);
        assert!(r
            .alarms
            .iter()
            .all(|a| a.id == AlarmId::Kms1 && a.halt == Some(HaltScope::All)));
        // Without pins, the same set-up is W-KMS-1 HALT All.
        let r = check(&cfg(), &catalog(), &ok, &[], &[], late());
        assert_eq!(r.alarms.len(), 3, "{:?}", r.alarms);
    }

    // FORMATS §71.142 (A), staging's shared account: AWS services (no principal ARN) and the SSO
    // admin using NON-box keys (Identity Center's CMK, alias/aws/ebs) are not judged; using a box
    // key still HALTs All; managing ANY key (CreateKey, PutKeyPolicy, …) by anyone but key-admin
    // still HALTs All.
    #[test]
    fn non_box_keys_on_a_shared_account_are_not_judged_but_key_management_is() {
        const IC: &str = "arn:aws:kms:eu-central-1:111122223333:key/mrk-0000aaaa";
        const EBS: &str = "arn:aws:kms:eu-central-1:111122223333:key/0000bbbb";
        let sso = "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_example-admin_x/alice";
        let mut ic = ev("e1", "Decrypt", Some(IC), Some("r1"), None, T0);
        ic.principal_arn = None;
        let mut ebs = ev(
            "e2",
            "GenerateDataKeyWithoutPlaintext",
            Some(EBS),
            Some("r2"),
            None,
            T0,
        );
        ebs.principal_arn = Some(sso.into());
        let mut ebs2 = ev("e3", "ReEncrypt", Some(EBS), Some("r3"), None, T0);
        ebs2.principal_arn =
            Some("arn:aws:sts::111122223333:assumed-role/aws:ec2-infrastructure/i".into());
        let r = check(&cfg(), &catalog(), &[ic, ebs, ebs2], &[], &[], late());
        assert!(r.alarms.is_empty(), "{:?}", r.alarms);
        // A box key used by a stranger, and key management on a non-box key: HALT All.
        let mut on_box = ev("e4", "Decrypt", Some(PASS), Some("r4"), None, T0);
        on_box.principal_arn = None;
        let mut create = ev("e5", "CreateKey", None, Some("r5"), None, T0);
        create.principal_arn = Some(sso.into());
        let mut policy = ev("e6", "PutKeyPolicy", Some(EBS), Some("r6"), None, T0);
        policy.principal_arn = Some(sso.into());
        let r = check(
            &cfg(),
            &catalog(),
            &[on_box, create, policy],
            &[],
            &[],
            late(),
        );
        assert_eq!(
            ids(&r),
            [
                (AlarmId::Kms1, Some(HaltScope::All)),
                (AlarmId::Kms1, Some(HaltScope::All)),
                (AlarmId::Kms1, Some(HaltScope::All))
            ]
        );
        // Fail closed (security review): a key named only by alias or bare box key id, no key
        // at all, or a ReEncrypt whose OTHER key is a box key is still judged.
        let stranger = |id: &str, op: &str, refs: Vec<String>| {
            let mut e = ev(id, op, None, Some(id), None, T0);
            e.principal_arn = Some(sso.into());
            e.key_refs = refs;
            e
        };
        let pass_id = PASS.rsplit_once(":key/").unwrap().1.to_string();
        let events = [
            stranger("f1", "Decrypt", vec!["alias/pb/passphrase".into()]),
            stranger("f2", "Decrypt", vec![pass_id]),
            stranger("f3", "Decrypt", vec![]),
            stranger("f4", "ReEncrypt", vec![EBS.into(), PASS.into()]),
            stranger(
                "f6",
                "ReEncrypt",
                vec![EBS.into(), "alias/pb/passphrase".into()],
            ),
        ];
        let r = check(&cfg(), &catalog(), &events, &[], &[], late());
        assert_eq!(r.alarms.len(), 5, "{:?}", r.alarms);
        // An alias next to the key ARN CloudTrail resolved it to (non-box): not judged.
        let ok = stranger("f5", "Decrypt", vec![EBS.into(), "alias/aws/ebs".into()]);
        let r = check(&cfg(), &catalog(), &[ok], &[], &[], late());
        assert!(r.alarms.is_empty(), "{:?}", r.alarms);
    }

    // Principals: key-admin is left to W-AWS; anyone else on a box key halts All. Other accounts
    // and read-only ops are not judged.
    #[test]
    fn principals_accounts_and_ops() {
        let mut admin = ev("e1", "PutKeyPolicy", Some(RB), Some("r1"), None, T0);
        admin.principal_arn = Some(ADMIN.into());
        let mut stranger = ev("e2", "Decrypt", Some(PASS), Some("r2"), None, T0);
        stranger.principal_arn = Some("arn:aws:sts::111122223333:assumed-role/other/x".into());
        let mut foreign = ev(
            "e3",
            "Sign",
            Some("arn:aws:kms:eu-central-1:999999999999:key/z"),
            Some("r3"),
            None,
            T0,
        );
        foreign.account_id = Some("999999999999".into());
        let read_only = ev("e4", "DescribeKey", Some(EX), Some("r4"), None, T0);
        let r = check(
            &cfg(),
            &catalog(),
            &[admin, stranger, foreign, read_only],
            &[],
            &[],
            late(),
        );
        assert_eq!(ids(&r), [(AlarmId::Kms1, Some(HaltScope::All))]);
        assert!(r.alarms[0]
            .detail
            .contains("neither the box role nor key-admin"));
    }

    // Security review: outsiders can't force or delay a HALT cheaply. A stranger's successful call
    // halts at once (no waiting for the ledger); a refused one only alarms; refused or foreign
    // events sharing a nonce are not W-KMS-2.
    #[test]
    fn outsiders_cannot_force_or_delay_halts() {
        let stranger = |id: &str, err: Option<&str>| {
            let mut e = ev(id, "Decrypt", Some(PASS), Some(id), Some(7), T0);
            e.principal_arn = Some("arn:aws:sts::111122223333:assumed-role/other/x".into());
            e.error_code = err.map(Into::into);
            e
        };
        let stalled = Clocks {
            now_ms: T0 + MIN,
            ledger_head_at_ms: T0 - MIN,
            trail_complete_until_ms: T0 + MIN,
        };
        let r = check(
            &cfg(),
            &catalog(),
            &[stranger("s1", None)],
            &[],
            &[],
            stalled,
        );
        assert_eq!(
            ids(&r),
            [(AlarmId::Kms1, Some(HaltScope::All))],
            "no waiting"
        );
        let r = check(
            &cfg(),
            &catalog(),
            &[stranger("s2", Some("AccessDenied"))],
            &[],
            &[],
            late(),
        );
        assert_eq!(ids(&r), [(AlarmId::Kms1, None)], "refused: alarm only");
        // Two refused box-role calls with the same nonce: no W-KMS-2 (each is still judged as unmatched).
        let refused_box = |id: &str| {
            let mut e = ev(id, "Sign", Some(EX), Some(id), Some(3), T0);
            e.error_code = Some("AccessDeniedException".into());
            e
        };
        let r = check(
            &cfg(),
            &catalog(),
            &[refused_box("b1"), refused_box("b2")],
            &[],
            &[],
            late(),
        );
        assert!(
            r.alarms.iter().all(|a| a.id != AlarmId::Kms2),
            "{:?}",
            r.alarms
        );
    }

    // ALARMS.md "HALT scope" per key class.
    // FORMATS §63: the door role may only GenerateDataKey/Decrypt a sealing key with Recipient; such
    // a call is then matched like the box's own. Anything else by the door halts All at once.
    #[test]
    fn door_role() {
        let door = "arn:aws:sts::111122223333:assumed-role/pb-door/i-0abc";
        let mk = |id: &str, op: &str, key: &str, attested: bool, n: u8| {
            let mut e = ev(id, op, Some(key), Some(&format!("rid-{id}")), Some(n), T0);
            e.principal_arn = Some(door.into());
            e.recipient_attested = attested;
            e
        };
        let ok = mk("d1", "Decrypt", SEAL, true, 1);
        let records = [rec(1, "Decrypt", None, "rid-d1", 1, T0)];
        let r = check(
            &cfg(),
            &catalog(),
            std::slice::from_ref(&ok),
            &records,
            &[],
            late(),
        );
        assert_eq!((r.matched, r.alarms.len()), (1, 0), "{:?}", r.alarms);
        // Allowed shape but no box record: an ordinary unmatched event (waits, then halts).
        let r = check(&cfg(), &catalog(), &[ok], &[], &[], late());
        assert_eq!(r.alarms[0].id, AlarmId::Kms1);
        for (e, why) in [
            (mk("d2", "Decrypt", SEAL, false, 2), "no Recipient"),
            (mk("d3", "Decrypt", PASS, true, 3), "not a sealing key"),
            (mk("d4", "Sign", SEAL, true, 4), "other op"),
            (mk("d5", "Encrypt", SEAL, true, 5), "encrypt"),
        ] {
            let early = Clocks {
                now_ms: T0,
                ledger_head_at_ms: T0,
                trail_complete_until_ms: T0,
            };
            let r = check(&cfg(), &catalog(), &[e], &[], &[], early);
            assert_eq!(
                ids(&r),
                [(AlarmId::Kms1, Some(HaltScope::All))],
                "{why}: halts at once"
            );
        }
    }

    #[test]
    fn halt_scopes() {
        let c = catalog();
        let mut e = ev("e", "Decrypt", Some(PASS), None, None, T0);
        assert_eq!(
            halt_scope(&c, &e),
            HaltScope::All,
            "passphrase without context"
        );
        e.encryption_context
            .insert("pb:key_ref".into(), "kr7".into());
        assert_eq!(halt_scope(&c, &e), HaltScope::Account("kr7".into()));
        let mut s = ev("e", "Decrypt", Some(SEAL), None, None, T0);
        s.encryption_context
            .insert("pb:pcr0".into(), "ab".repeat(48));
        assert_eq!(halt_scope(&c, &s), HaltScope::BoxVersion("ab".repeat(48)));
        assert_eq!(
            halt_scope(&c, &ev("e", "Encrypt", Some(RB), None, None, T0)),
            HaltScope::Tenant("t1".into())
        );
        assert_eq!(
            halt_scope(
                &c,
                &ev(
                    "e",
                    "Sign",
                    Some("arn:aws:kms:x:111122223333:key/unknown"),
                    None,
                    None,
                    T0
                )
            ),
            HaltScope::All
        );
        assert_eq!(
            halt_scope(&c, &ev("e", "CreateKey", None, None, None, T0)),
            HaltScope::All
        );
    }

    // W-KMS-5: a lost-answer CreateKey whose new key no record knows.
    #[test]
    fn orphan_create_key() {
        let mut e = ev("e1", "CreateKey", None, Some("r1"), Some(8), T0);
        e.created_key_arn = Some("arn:aws:kms:eu-central-1:111122223333:key/orphan".into());
        let r = check(
            &cfg(),
            &catalog(),
            &[e.clone()],
            &[rec(1, "CreateKey", None, "", 8, T0)],
            &[],
            late(),
        );
        assert_eq!(ids(&r), [(AlarmId::Kms5, None)]);
        e.created_key_arn = Some(EX.into());
        let r = check(
            &cfg(),
            &catalog(),
            &[e],
            &[rec(1, "CreateKey", None, "", 8, T0)],
            &[],
            late(),
        );
        assert!(r.alarms.is_empty(), "known key: no orphan");
    }

    // W-KMS-6: an answered record that CloudTrail never logged, judged once the trail is complete past it.
    #[test]
    fn record_without_event() {
        let records = [
            rec(1, "Sign", Some("kr1"), "r1", 1, T0),
            rec(2, "Sign", Some("kr1"), "", 2, T0),
            rec(3, "GetPublicKey", Some("kr1"), "r3", 3, T0),
        ];
        let mut clocks = late();
        clocks.trail_complete_until_ms = T0 + 29 * MIN;
        assert!(
            check(&cfg(), &catalog(), &[], &records, &[], clocks)
                .alarms
                .is_empty(),
            "trail not complete yet"
        );
        let r = check(&cfg(), &catalog(), &[], &records, &[], late());
        assert_eq!(
            ids(&r),
            [(AlarmId::Kms6, None)],
            "lost-answer and read-only records excluded"
        );
    }

    // W-KMS-4: a sent order needs at least one answered Sign/GenerateMac.
    #[test]
    fn sent_needs_an_answered_signature() {
        let mut lost = rec(1, "Sign", Some("kr1"), "", 1, T0);
        lost.order_request_id = Some("o1".into());
        let mut ok = rec(2, "GenerateMac", Some("kr1"), "r2", 2, T0);
        ok.order_request_id = Some("o2".into());
        let mut lost2 = rec(3, "Sign", Some("kr1"), "", 3, T0);
        lost2.order_request_id = Some("o2".into());
        let sent = |o: &str| SentRec {
            order_request_id: o.into(),
            at_ms: T0,
        };
        let r = check(
            &cfg(),
            &catalog(),
            &[],
            &[lost, ok, lost2],
            &[sent("o1"), sent("o2"), sent("o3"), sent("o1")],
            Clocks {
                trail_complete_until_ms: 0,
                ..late()
            },
        );
        let subjects: Vec<_> = r
            .alarms
            .iter()
            .map(|a| (a.id, a.subject.as_str()))
            .collect();
        assert_eq!(
            subjects,
            [(AlarmId::Kms4, "order o1"), (AlarmId::Kms4, "order o3")]
        );
    }

    #[test]
    fn assumed_role_prefixes() {
        assert_eq!(
            assumed_role_prefix("arn:aws:iam::111122223333:role/path/pb-box").as_deref(),
            Some("arn:aws:sts::111122223333:assumed-role/pb-box/")
        );
        assert_eq!(
            assumed_role_prefix("arn:aws:iam::111122223333:user/x"),
            None
        );
        // A role whose name merely starts with the box role's name is not the box role.
        let mut e = ev("e", "Sign", Some(EX), Some("r"), None, T0);
        e.principal_arn = Some("arn:aws:sts::111122223333:assumed-role/pb-box-evil/s".into());
        assert_eq!(classify(&cfg(), &e), Principal::Other);
    }

    /// pb-watch: a mode-A rule-book key shared by many tenants halts `All` (no tenant is named by
    /// the key, and never by the event's caller-chosen context); a record without key_ref agrees
    /// on it as on any rule-book key.
    #[test]
    fn shared_rulebook_key_halts_all_and_agrees_like_a_rulebook_key() {
        const SHARED: &str = "arn:aws:kms:eu-central-1:111122223333:key/rb-shared";
        let catalog = KeyCatalog {
            keys: BTreeMap::from([(SHARED.to_string(), KeyClass::RuleBookShared)]),
        };
        let mut e = ev("x", "Decrypt", Some(SHARED), Some("r1"), Some(1), T0);
        // Even with a tenant in the context the caller chose, the scope stays All.
        e.encryption_context
            .insert("pb:tenant".into(), "victim".into());
        assert_eq!(halt_scope(&catalog, &e), HaltScope::All);
        assert!(key_agrees(
            &catalog,
            &rec(1, "Decrypt", None, "r1", 1, T0),
            &e
        ));
        // An unknown key is All as before.
        assert_eq!(halt_scope(&KeyCatalog::default(), &e), HaltScope::All);
    }
}
