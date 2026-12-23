# caphub-watch: alarm list

The checks `caphub watch` runs and the alarms it raises.

Each alarm names its SPEC rule ID in `tests/spec/RULES.md` (the
`WAT` section) where one exists. Code and tests cite the `W-` IDs.

**Action:**
- **HALT:** the watcher signs a scoped `off_switch` for the account with the `watcher_off` key
  (off-only). People investigate, and 2 of 3 switch it back on.
- **HIGH:** an alarm with high severity; people investigate.
- **ALARM:** an email to the alarm list.

Every alarm goes to the alarm list. HALT alarms also halt.

**Input:**
- **TRAIL:** CloudTrail S3 delivery. Locally, aws-gate's trail.
- **LEDGER:** pb-ledger's reader API: the watcher's own caller identity, read-only, **`box.record` events only** in every stream, plus a listing of pseudonymous stream ids and heads. Outsiders running `caphub watch` see only their own streams, so their KMS checks are limited accordingly.
- **RLOG:** the release log through pb-releaselog.
- **AWS:** IAM, KMS and Roles Anywhere reads by the watcher's own read-only role.

**Local:** `yes` means tested on the pb-local stack. `stub` means AWS-only; it is stubbed in the local build and
tested against recorded fixtures.

## KMS use ↔ box records (TRAIL + LEDGER)

| ID | Alarm when | Action | SPEC | Local |
| --- | --- | --- | --- | --- |
| W-KMS-1 | A CloudTrail event for a matched operation (`Sign`, `GenerateMac`, `Decrypt`, `GenerateDataKey*`, `Encrypt`, `ReEncrypt*`, `CreateKey`, `GetParametersForImport`, `ImportKeyMaterial`, `ScheduleKeyDeletion`, `CancelKeyDeletion`, `EnableKey`, `PutKeyPolicy`, `CreateAlias`, `TagResource`) on a box-account key has no `KmsCall` record. Matching is by `aws_request_id`, or else by `client_nonce` within the time window. | HALT | WAT-6, WAT-7, WAT-15 | yes |
| W-KMS-1-EDGE | A box-role call that W-KMS-1 would HALT, allowed as a switch edge: its request id and operation match a verified `KmsCall` record of a switched-off version (dropped, W-LED-9), and its CloudTrail time lies after that version's off_switch and before another version's first verified record, its re-activation, or a `PutKeyPolicy` removing it. Reported, never a silent pass; the record stays dropped. | ALARM | (none) | yes |
| W-KMS-2 | One nonce appears in more than one CloudTrail event, or in more than one `KmsCall` record. | HALT | WAT-15 | yes |
| W-KMS-3 | An event that matches only by nonce, where the principal (a box-role session, or the door role for its sealing-key calls), operation, key or time window disagrees with the record. It counts as unmatched. | HALT | WAT-15 | yes |
| W-KMS-4 | An order has a `sent` record, but every one of its `Sign`/`GenerateMac` records has an empty `aws_request_id`. | HIGH | WAT-15 | yes |
| W-KMS-5 | Orphan `CreateKey`: a CloudTrail `CreateKey` matched by nonce to a lost-answer record, whose key is not in any KeyRecord. It is reported so key-admin can delete it. | ALARM | (none) | yes |
| W-KMS-6 | A `KmsCall` with a non-empty `aws_request_id` that never appears in CloudTrail within the delivery window plus slack. Either the trail is incomplete or the record is invented. `MaybeReached` records (empty id) are excluded. | ALARM | (none) | yes |

## AWS account changes (TRAIL, AWS)

| ID | Alarm when | Action | SPEC | Local |
| --- | --- | --- | --- | --- |
| W-AWS-1 | Any key-admin session (`AssumeRole` of the key-admin role). | ALARM | (none) | stub |
| W-AWS-2 | Any `PutKeyPolicy`. | ALARM | WAT-14 | yes |
| W-AWS-3 | Any alias change (`CreateAlias`, `UpdateAlias`, `DeleteAlias`). A sealing alias (`alias/pb/sealing/<pcr0>`) created by anyone but the key-admin role, or a second one, also HALTs `BoxVersion(pcr0)` (see W-AWS-15). | ALARM | WAT-14 | yes |
| W-AWS-4 | Any `CancelKeyDeletion` or `EnableKey`, which is a key-admin restore. | ALARM | (none) | yes |
| W-AWS-5 | The number of exchange keys grows. | ALARM | (none) | yes |
| W-AWS-9 | A trail is switched off or changed (`StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`), or an hourly CloudTrail digest is missing or fails validation. | ALARM | WAT-8 | stub |
| W-AWS-10 | The door instance role made an S3 call other than list (prefix `sealed/`), get, or put under `sealed/` in the signing bucket. In-scope calls are expected only around box boots. | HALT | (none) | yes |
| W-AWS-11 | The door role uploaded under `sealed/` a name other than `sealed/<pcr0>/box-keys-<n:04>.json` (n ≥ 1, canonical: 4 to 10 digits), or more than 2 uploads for one PCR0 within 24 hours (refused attempts count, except 412 PreconditionFailed, a lost create-only race). A multi-instance first boot of one version can also trigger it. A genuine door writes about one per box version; a flood leaves undeletable junk the box must list past. | ALARM | (none) | yes |
| W-AWS-12 | `UpdateAssumeRolePolicy` on any role in a judged account (successful or refused). Trust policies are set when a role is created (the box role's by the activation tool); later changes are confirmed by people. `PutKeyPolicy` on any key is W-AWS-2, and `CreateAlias` (including `alias/pb/sealing/*`) is W-AWS-3. | ALARM | (none) | yes |
| W-AWS-13 | Admin guardrails: any action the guardrail policies deny, from any principal (IAM changes to the door, box, key-admin or publisher roles and to the guardrail policy or guarded groups; the door instance, its EIP, endpoints, security groups and routes; serial console; bucket policy, encryption, ownership, lifecycle, Object Lock, versioning, public access, request payment and ACL changes), the IAM changes no policy can deny (`CreateUser`, `CreateRole`, `CreateAccessKey`, `PutUserPolicy`, `AttachUserPolicy`), and `CreateStack` / `CreateStackSet` / `CreateChangeSet` or an `AssumeRole` of a `cdk-*` role (and their updates, deletes, executions, stack policies and termination protection) by anyone but a named deployer; steps inside a CDK deploy (a `cdk-*` role session, or CloudFormation itself) are exempt. `RunInstances` stands for `iam:PassRole`, which has no event of its own. Successful or refused. `PutKeyPolicy`, alias, trail and trust-policy changes are W-AWS-2, -3, -9 and -12. | ALARM | (none) | yes |
| W-AWS-15 | A control change on a resolved sealing key (`alias/pb/sealing/<pcr0>`), any principal (deployer, admin and root included), denied attempts included: `CreateGrant`, `PutKeyPolicy` or another policy/grant change → HALT `BoxVersion(pcr0)`; `ScheduleKeyDeletion` → ALARM only when the key-admin role retires a version already switched off in the release log, otherwise HALT `BoxVersion`; `DisableKey` / `CancelKeyDeletion` → ALARM, plus HALT `BoxVersion` if the version is live. Sealing keys are resolved from the activation-era CloudTrail (`CreateAlias` + `CreateKey` by the key-admin role); a sealing `CreateAlias` by anyone else (even before activation), or a second one, is W-AWS-3 with HALT `BoxVersion`; a failed key-admin `CreateAlias` alarms, and with AlreadyExists HALTs `BoxVersion` unless the alias already points at a key key-admin created; a version activated before the trail began is listed unresolvable (pre-trail) and its KMS checks are partial. The HALT cases carry a halt scope on an ALARM id (the watcher exits 1 for them). | ALARM | (none) | yes |
| W-AWS-15-UNCOVERED | A version the release log still allows (activated, not switched off) whose sealing key could not be resolved from the verified trail (pre-trail or unresolved): W-AWS-15 cannot cover its key. A coverage gap, never a pass: the run exits 2 (unless a HALT). Switched-off versions stay "partial" in the summary. | ALARM | (none) | yes |

## Box record streams (LEDGER)

| ID | Alarm when | Action | SPEC | Local |
| --- | --- | --- | --- | --- |
| W-LED-1 | A `seq` gap or repeat within a boot. | ALARM | ORD-8 | yes |
| W-LED-2 | `head_regressed`: a head with a lower seq arrives after a higher one for the same chain and id. | ALARM | WAT-12 | yes |
| W-LED-3 | `boot_overlap`: a new boot's first record arrives while the current boot is still active. | ALARM | WAT-12 | yes |
| W-LED-4 | `head_conflict`: two box records name the same (chain, id, seq) with different content. | HIGH | LED-17 | yes |
| W-LED-5 | A `Startup` record has `prev_verified = false`. | ALARM | WAT-13 | yes |
| W-LED-6 | `box-boots/latest` returned 404 (`prev_boot_id` = None) after the deployment's first boot. | ALARM | WAT-13 | yes |
| W-LED-7 | `prev_boot_id` or `prev_last_seq` differs from the stream's actual last boot and its highest contiguous seq. | ALARM | WAT-13 | yes |
| W-LED-8 | The PCR0 allow-list pb-ledger serves (`GET /v1/box-pcr0-allow`) differs from the one the watcher recomputes from RLOG. | ALARM | LED-13 | yes |
| W-LED-9 | A record whose `record_key_id` has no pin from a verified attestation. Also a second TLS SPKI for an already-pinned PCR0. | ALARM | LED-11 | yes |
| W-LED-12 | A box record that names an epoch is refuted by the signed epoch roots (forged or foreign root, wrong pin, edited leaf set, other pair), its claim is unreadable, or the anchor-hash chain is broken. Records not yet provable are reported as status, never as a pass. | ALARM | — | yes |
| W-LED-13 | A leaf tag appears in more than one epoch's leaf set. Since witnesses are gone, nothing else refuses a reused tag, and the watcher is the one place that sees every leaf set. | ALARM | (none) | stub |

## Release log (RLOG)

Every no-op entry raises an alarm. pb-releaselog reports the reason, and the watcher turns each one into an
alarm with that reason.

| ID | Alarm when | Action | SPEC | Local |
| --- | --- | --- | --- | --- |
| W-REL-1 | A gap or duplicate number, or an entry with a bad or unknown signature (no-op). | ALARM | WAT-2, REL-10 | yes |
| W-REL-2 | An activation less than 14 days after its release's **visible** time (the latest S3 stored time of any key up to and including the release), fast lane excepted. | ALARM | WAT-2, REL-15 | yes |
| W-REL-3 | An object that is oversize, unparsable or non-canonical, carries a wrong `log_id` or `v`, lacks a full-object checksum, or is a delete marker or an extra version. | ALARM | REL-9, REL-26, REL-34 | yes |
| W-REL-4 | `equivocation`: a validly signed entry has the next seq with a wrong `prev_hash`, or an already-used seq with different content. It is judged under the key set in force at that seq. | HIGH | REL-9 | yes |
| W-REL-5 | `NoSuchRelease`, an activation whose PCRs differ from its release, a malformed switch scope, a bad key set, malformed `box_config_sha256`/`box_main`, a box release past the log's ceiling without them, or `dev-log` in `box_main` on a non-dev-only log, a malformed integration, an activation that names no integration, or a malformed `void_entry` (all no-ops). | ALARM | REL-29, REL-30, REL-36 | yes |
| W-REL-6 | `dev_passed` not all green: an entry reporting failed, skipped or not-run tests, or a suite that did not provably run (no-op). | ALARM | — | yes |
| W-REL-7 | A malformed `dev_passed` entry (no-op). | ALARM | — | yes |
| W-REL-8 | The live box release's signed box config fails the box-config rule: off the dev-only log, an `aws.roots_pem` other than exactly Amazon Root CA 1–4 (fingerprints compiled into caphub), a non-AWS attestation root, or any other refusal of the shared rule (stand-in key, non-vsock route, non-Amazon host, wrong log root). | ALARM | — | yes |
| W-REL-9 | The next release-log entry is signed by a key in force but cannot be read by this watcher, with fewer signatures than stop it (2 engineers or 2 managers: then the watcher exits 6). A newer format of a one-signature kind, or a misused key. Never junk. | ALARM | — | yes |

**Integrations are a notice, not an alarm.** Every run lists them in the summary's `integrations`: for each
exchange the one in force (its entry, its activation, and whether that was the fast lane), and every published one
that has not been activated, with the time before which only the fast lane can activate it. Until it is activated
anyone may object. These lines do not change the exit code.

## Sealed box keys

| ID | Alarm when | Action | SPEC | Local |
| --- | --- | --- | --- | --- |
| W-BOX-2 | The watcher's own listing of `sealed/<pcr0>/` shows a name other than `box-keys-{n:04}.json` (n ≥ 1), or more than one file for a PCR0. This is in addition to the box's own skip logic. | ALARM | (none) | yes |

## Matching window and halt timing (W-KMS-1..3)

- An event matches a record only if the record's `at` (AWS-trusted time) is within **±5 minutes**
  of the event's `eventTime`.
- An unmatched event HALTs only when **both** of these hold:
  - at least **30 minutes** have passed since its `eventTime`;
  - the ledger's contiguous head for that boot has reached a record whose `at` is past `eventTime` + 5 min.

  Until then it stays pending. This way a slow ledger or CloudTrail delivery can't cause a false halt.

## HALT scope

The `off_switch` covers what the event's key controls. One `watcher_off` signature is enough to switch
off, and switching back on needs 2 of 3.

| Key the event used | Scope |
| --- | --- |
| Exchange key | `Account` (the key's `key_ref`) |
| Passphrase key (`Decrypt`) | `Account` (`pb:key_ref` from the event's encryption context) |
| Rule-book key | `Tenant` (`pb:tenant`) |
| Sealing key | `BoxVersion` (`pb:pcr0` from the event's encryption context) |
| Unknown key, `CreateKey`, or any other box-role use that can't be attributed | `All` |
| Any KMS event by the door instance role other than `GenerateDataKey`/`Decrypt` on a sealing key with Recipient | `All`, at once |

## Implementation status (caphub-watch library)

- **Reader requirement** (for the I/O layer): CloudTrail events feed the checks only
  from log files whose SHA-256 matches a verified digest (`digest::check`); a log file in no digest is
  W-AWS-9. Event ids delivered with differing contents keep every copy (`trail::dedupe`) and raise
  W-AWS-9 (`trail::conflict_alarms`).
