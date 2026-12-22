//! Entry bodies, built from the log and from build manifests rather than typed in. These checks catch operator mistakes early with a clear message; the
//! dry-run through pb-releaselog (the readers' rules) still decides.

use std::net::IpAddr;

use pb_formats::releaselog::{
    BuildManifest, EntryBody, ImageRef, KeySetMember, Pcrs, Role, SwitchScope,
};
use pb_formats::{B64u, Hash32};

use crate::log::LogView;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum KindError {
    #[error("{0}")]
    Bad(String),
}

fn bad<T>(m: impl Into<String>) -> Result<T, KindError> {
    Err(KindError::Bad(m.into()))
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn pcrs_ok(p: &Pcrs) -> bool {
    [&p.pcr0, &p.pcr1, &p.pcr2]
        .iter()
        .all(|s| is_lower_hex(s, 96) && !s.bytes().all(|b| b == b'0'))
}

/// Which log a build is for (`BuildManifest.log`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogName {
    /// Staging + production share one log.
    Prod,
    Dev,
}

impl LogName {
    pub fn as_str(self) -> &'static str {
        match self {
            LogName::Prod => "prod",
            LogName::Dev => "dev",
        }
    }
}

/// What a `release` entry is made from.
pub struct ReleaseInput<'a> {
    pub component: &'a str,
    pub version: &'a str,
    pub source_sha256: Hash32,
    /// One reproducible-build manifest per image, all from one commit.
    pub manifests: &'a [BuildManifest],
    /// The image whose PCR0–2 identify an enclave release (the box); None for other components.
    pub enclave_image: Option<&'a str>,
    pub build_record: Option<String>,
    pub log: LogName,
    /// The trust root of the log being written: every image must have been built with it.
    pub trust_root: &'a Hash32,
    /// The committed `release/box-config.<log>.json` at the release commit.
    pub box_config: &'a [u8],
    /// The mode A key list of the last activated release of this component, from
    /// [`previous_mode_a_list`]: the new list must extend it.
    pub previous_mode_a: Option<&'a [String]>,
    /// the box-main binary of a box release (`--box-main FILE`, written by the box
    /// build beside its manifest). Required for a box release, refused for any other.
    pub box_main: Option<pb_formats::releaselog::BoxMain>,
}

/// the ONE box-config rule shared by the release tool and verify
/// (pb_releaselog::box_config_refusal), keyed on the log's TRUST ROOT, never on --log ("dev" is
/// staging's log). Off the dev-only root: attestation must be the Nitro device and the AWS Nitro
/// root, the config must name this log's root, vsock only, Amazon endpoints only, no dev-only root.
pub fn box_config_check(trust_root: &Hash32, cfg: &[u8]) -> Result<(), KindError> {
    pb_releaselog::box_config_refusal(trust_root, cfg)
        .map_err(|e| KindError::Bad(format!("box config refused: {e}")))
}

/// A `release` body from build manifests.
pub fn release(r: &ReleaseInput) -> Result<EntryBody, KindError> {
    let Some(first) = r.manifests.first() else {
        return bad("a release needs at least one build manifest");
    };
    // The log is public and read by many tools: plain, short names only.
    let name_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    };
    if !name_ok(r.component) || !name_ok(r.version) {
        return bad("component and version must be 1-64 chars of [A-Za-z0-9._+-]");
    }
    if r.build_record
        .as_deref()
        .is_some_and(|b| b.is_empty() || b.len() > 512 || !b.bytes().all(|c| c.is_ascii_graphic()))
    {
        return bad("build_record must be 1-512 printable characters without spaces (a URL)");
    }
    if !r.source_sha256.is_valid() {
        return bad("source_sha256 is not 64 lowercase hex");
    }
    let mut names = std::collections::BTreeSet::new();
    let mut images = Vec::new();
    for m in r.manifests {
        if m.v != pb_formats::FORMAT_VERSION {
            return bad(format!("{}: unknown manifest version {}", m.image, m.v));
        }
        if !names.insert(m.image.as_str()) {
            return bad(format!("image {} listed twice", m.image));
        }
        if m.commit != first.commit || !is_lower_hex(&m.commit, 40) {
            return bad("every manifest must be from the same 40-hex commit");
        }
        if m.log != r.log.as_str() {
            return bad(format!(
                "{} was built for the {} log, not {}",
                m.image,
                m.log,
                r.log.as_str()
            ));
        }
        // SHA-256 of the log's trust-root FILE (64 hex + "\n"), as the image build records it and
        // `caphub verify rebuild` checks it; not the root value itself.
        let root_file_sha256 = trust_root_file_sha256(r.trust_root);
        if m.trust_root_sha256 != root_file_sha256 {
            return bad(format!(
                "another trust root: want trust_root_sha256 {} (file of root {}); {} has {}",
                root_file_sha256.0,
                r.trust_root.0,
                m.image.chars().take(64).collect::<String>(),
                m.trust_root_sha256.0.chars().take(64).collect::<String>()
            ));
        }
        // OCI digest form only.
        let digest_ok = m
            .docker_image_id
            .strip_prefix("sha256:")
            .is_some_and(|h| is_lower_hex(h, 64));
        if !digest_ok || !m.input_fingerprint.is_valid() {
            return bad(format!(
                "{}: digest must be sha256:<64 lowercase hex>",
                m.image
            ));
        }
        images.push(ImageRef {
            name: m.image.clone(),
            digest: m.docker_image_id.clone(),
            inputs_sha256: m.input_fingerprint.clone(),
        });
    }
    images.sort_by(|a, b| a.name.cmp(&b.name));
    // every image was built from the committed box config, whose mode A list extends
    // the last activated release's.
    box_config_check(r.trust_root, r.box_config)?;
    let arns = crate::relfiles::read_box_config(r.box_config, r.log)?;
    let cfg_sha = Hash32::of(r.box_config);
    for m in r.manifests {
        if m.box_config_sha256 != cfg_sha {
            return bad(format!(
                "{} was built from another box config (box_config_sha256 differs from the committed file)",
                m.image
            ));
        }
        if m.rulebook_mode_a_kms_arns != arns {
            return bad(format!(
                "{}: rulebook_mode_a_kms_arns differs from the committed box config",
                m.image
            ));
        }
    }
    if let Some(prev) = r.previous_mode_a {
        pb_formats::releaselog::check_mode_a_kms_arns(&arns, Some(prev))
            .map_err(|e| KindError::Bad(crate::relfiles::mode_a_message(&e)))?;
    }
    let pcrs = match r.enclave_image {
        None => None,
        Some(name) => {
            let Some(m) = r.manifests.iter().find(|m| m.image == name) else {
                return bad(format!("no manifest for the enclave image {name}"));
            };
            if !pcrs_ok(&m.pcrs) {
                return bad("the enclave image's PCRs are malformed or all zeros (debug mode)");
            }
            Some(m.pcrs.clone())
        }
    };
    // a box release names its config and its box-main binary; no other release does.
    let is_box = images
        .iter()
        .any(|i| i.name == pb_releaselog::BOX_IMAGE_NAME);
    let (box_config_sha256, box_main) = match (is_box, &r.box_main) {
        (true, Some(b)) => (Some(cfg_sha.clone()), Some(b.clone())),
        (true, None) => return bad("a box release needs --box-main FILE"),
        (false, Some(_)) => {
            return bad("--box-main is for a box release only (no image named box)")
        }
        (false, None) => (None, None),
    };
    let body = EntryBody::Release {
        component: r.component.to_string(),
        version: r.version.to_string(),
        commit: first.commit.clone(),
        source_sha256: r.source_sha256.clone(),
        images,
        pcrs,
        build_record: r.build_record.clone(),
        box_config_sha256,
        box_main,
    };
    pb_releaselog::check_release_box_image(&body)
        .map_err(|e| KindError::Bad(format!("release refused: {e}")))?;
    Ok(body)
}

/// The mode A key list a new release of `component` must extend: that of the last activated
/// release of the same component, read from `previous` (one build manifest of that release). The log's
/// release entry doesn't carry the list, so the manifest is tied to it by commit, image name, digest and
/// input fingerprint. `None` when the component was never activated.
///
/// Those values are all public in the log, and the list itself is bound only through the
/// image (its baked config), which this tool can't open. So this catches passing the wrong manifest,
/// not a hand-written one claiming another list. The real gates are the signers' review of the
/// box-config diff and the reproducible rebuild, which recomputes the manifest from the commit.
pub fn previous_mode_a_list<'m>(
    view: &LogView,
    component: &str,
    previous: Option<&'m BuildManifest>,
) -> Result<Option<&'m [String]>, KindError> {
    let last = view.valid().iter().rev().find_map(|(e, _)| {
        let EntryBody::Activation { release_seq, .. } = e.body else {
            return None;
        };
        match view.entry(release_seq).map(|r| &r.body) {
            Some(EntryBody::Release {
                component: c,
                commit,
                images,
                ..
            }) if c == component => Some((release_seq, commit, images)),
            _ => None,
        }
    });
    let Some((seq, commit, images)) = last else {
        return match previous {
            None => Ok(None),
            Some(_) => bad(format!(
                "{component} has no activated release: drop --previous-manifest"
            )),
        };
    };
    let Some(m) = previous else {
        return bad(format!(
            "release seq {seq} of {component} is activated: give one of its build manifests with --previous-manifest, so the new mode A key list can be checked against it"
        ));
    };
    let same_image = images.iter().any(|i| {
        i.name == m.image && i.digest == m.docker_image_id && i.inputs_sha256 == m.input_fingerprint
    });
    if m.commit != *commit || !same_image {
        return bad(format!(
            "--previous-manifest is not a build manifest of release seq {seq} (commit, image digest or input fingerprint differ)"
        ));
    }
    pb_formats::releaselog::check_mode_a_kms_arns(&m.rulebook_mode_a_kms_arns, None).map_err(
        |e| {
            KindError::Bad(format!(
                "--previous-manifest: {}",
                crate::relfiles::mode_a_message(&e)
            ))
        },
    )?;
    Ok(Some(&m.rulebook_mode_a_kms_arns))
}

/// The release entry `release_seq` names, with its PCRs.
fn release_pcrs(view: &LogView, release_seq: u64) -> Result<Option<&Pcrs>, KindError> {
    match view.entry(release_seq).map(|e| &e.body) {
        Some(EntryBody::Release { pcrs, .. }) => Ok(pcrs.as_ref()),
        _ => bad(format!("seq {release_seq} is not a valid release entry")),
    }
}

/// Whether the valid entry `seq` is an integration.
pub(crate) fn is_integration(view: &LogView, seq: u64) -> bool {
    matches!(
        view.entry(seq).map(|e| &e.body),
        Some(EntryBody::Integration { .. })
    )
}

/// What staging can run and pass: a release or an integration entry.
fn staged_subject(view: &LogView, seq: u64) -> Result<(), KindError> {
    if is_integration(view, seq) {
        return Ok(());
    }
    release_pcrs(view, seq).map(|_| ())
}

fn staging_passed(view: &LogView, release_seq: u64) -> bool {
    view.valid()
        .iter()
        .any(|(e, _)| matches!(e.body, EntryBody::StagingPassed { release_seq: r, .. } if r == release_seq))
}

/// `run_staging`, `run_production` or `watcher_version` for an existing release; `run_staging` also for an
/// integration entry.
pub fn release_ref(
    view: &LogView,
    kind: RefKind,
    release_seq: u64,
) -> Result<EntryBody, KindError> {
    match kind {
        RefKind::RunStaging => staged_subject(view, release_seq)?,
        RefKind::RunProduction | RefKind::WatcherVersion => {
            release_pcrs(view, release_seq)?;
        }
    }
    Ok(match kind {
        RefKind::RunStaging => EntryBody::RunStaging { release_seq },
        RefKind::RunProduction => EntryBody::RunProduction { release_seq },
        RefKind::WatcherVersion => EntryBody::WatcherVersion { release_seq },
    })
}

/// The door installs only a box whose release signs its config, so activating any other release would name a version
/// nothing can run. Readers still replay such activations already in a log; only new ones are refused.
fn activatable(report: &pb_releaselog::LogReport, release_seq: u64) -> Result<(), KindError> {
    match report.releases.get(&release_seq) {
        // Readers refuse malformed fields with the release itself, so present means valid.
        Some(r) if r.box_config_sha256.is_none() || r.box_main.is_none() => bad(format!(
            "release {release_seq} signs no box config: it can't be activated; sign a new release instead"
        )),
        // No such release: refused by the readers' own rule.
        _ => Ok(()),
    }
}

/// What the release command may create on this log, checked when a draft
/// is made, signed, checked and published. A `release` must name its stand-in images correctly
/// (exactly one `box` with PCRs, none without, at most one `pb-box-client`); a `run_staging` needs a
/// `dev_passed` that admits the release once the log has registered the dev runner Kd (
/// the log decides, never a setting; a log without Kd, e.g. prod, is never gated, the same
/// as the staging installer; a new entry always comes after `dev_runner_since`). Both rules are
/// pb-releaselog's, called, never reimplemented.
pub fn admission(report: &pb_releaselog::LogReport, body: &EntryBody) -> Result<(), KindError> {
    pb_releaselog::check_release_box_image(body)
        .map_err(|e| KindError::Bad(format!("release refused: {e}")))?;
    if let EntryBody::Activation { release_seq, .. } = body {
        activatable(report, *release_seq)?;
    }
    if let (EntryBody::RunStaging { release_seq }, Some(_)) = (body, report.dev_runner_since) {
        report
            .dev_gate(*release_seq)
            .map_err(|e| KindError::Bad(format!("run_staging refused: {e}")))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    RunStaging,
    RunProduction,
    WatcherVersion,
}

/// `staging_passed` of a release or an integration entry: the runner's report, by hash.
pub fn staging_passed_body(
    view: &LogView,
    release_seq: u64,
    report: &[u8],
) -> Result<EntryBody, KindError> {
    staged_subject(view, release_seq)?;
    Ok(EntryBody::StagingPassed {
        release_seq,
        report_sha256: Hash32::of(report),
    })
}

/// `activation` of an enclave release: PCR0 taken from the release entry, staging passed,
/// and a reason for the fast lane.
pub fn activation(
    view: &LogView,
    release_seq: u64,
    fast_lane: bool,
    reason: Option<String>,
) -> Result<EntryBody, KindError> {
    let Some(pcrs) = release_pcrs(view, release_seq)? else {
        return bad(format!(
            "release {release_seq} has no PCRs: only enclave releases are activated"
        ));
    };
    activatable(
        &view.report().map_err(|e| KindError::Bad(e.to_string()))?,
        release_seq,
    )?;
    if !staging_passed(view, release_seq) {
        return bad(format!(
            "release {release_seq} has no staging_passed entry yet"
        ));
    }
    if fast_lane && reason.as_deref().is_none_or(|r| r.trim().is_empty()) {
        return bad("a fast-lane activation needs a reason");
    }
    Ok(EntryBody::Activation {
        release_seq,
        pcr0: pcrs.pcr0.clone(),
        fast_lane,
        reason,
    })
}

/// A switch scope from its command-line form: `all`, `exchange:<name>`, `tenant:<hex>`,
/// `account:<hex>`, `identity:<hex>`, `box-version:<pcr0>`. Malformed scopes are refused here,
/// never published as an off switch that matches nothing.
pub fn parse_scope(s: &str) -> Result<SwitchScope, KindError> {
    let (kind, arg) = s.split_once(':').unwrap_or((s, ""));
    let hash = |what: &str| -> Result<Hash32, KindError> {
        let h = Hash32(arg.to_string());
        if h.is_valid() {
            Ok(h)
        } else {
            bad(format!("{what} must be 64 lowercase hex"))
        }
    };
    let scope = match (kind, arg) {
        ("all", "") => SwitchScope::All,
        ("exchange", e) => SwitchScope::Exchange {
            exchange: serde_json::from_value(serde_json::Value::String(e.into()))
                .or_else(|_| bad(format!("unknown exchange {e:?}")))?,
        },
        ("tenant", _) => SwitchScope::Tenant {
            tenant: hash("tenant")?,
        },
        ("account", _) => SwitchScope::Account {
            key_ref: hash("account key_ref")?,
        },
        ("identity", _) => SwitchScope::Identity {
            identity: hash("identity")?,
        },
        ("box-version", p) if is_lower_hex(p, 96) && !p.bytes().all(|b| b == b'0') => {
            SwitchScope::BoxVersion { pcr0: p.into() }
        }
        ("box-version", _) => return bad("box-version needs a 96-hex PCR0"),
        _ => return bad(format!("unknown scope {s:?}")),
    };
    Ok(scope)
}

pub fn off_switch(scope: SwitchScope, reason_code: &str) -> Result<EntryBody, KindError> {
    let ok = !reason_code.is_empty()
        && reason_code.len() <= 64
        && reason_code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if !ok {
        return bad(
            "reason_code must be 1-64 chars of [a-z0-9_-] (the log is public: no free text)",
        );
    }
    Ok(EntryBody::OffSwitch {
        scope,
        reason_code: reason_code.into(),
    })
}

pub fn on_switch(scope: SwitchScope) -> EntryBody {
    EntryBody::OnSwitch { scope }
}

fn server_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

pub fn server_enroll(server_id: &str, ip: &str, public_key: &B64u) -> Result<EntryBody, KindError> {
    if !server_id_ok(server_id) {
        return bad("server_id must be 1-64 chars of [A-Za-z0-9._-]");
    }
    let parsed: IpAddr = ip
        .parse()
        .or_else(|_| bad(format!("{ip:?} is not an IP address")))?;
    if parsed.to_string() != ip {
        return bad("write the IP address in its canonical form");
    }
    if public_key.decode().map(|k| k.is_empty()).unwrap_or(true) {
        return bad("public_key is not base64url");
    }
    Ok(EntryBody::ServerEnroll {
        server_id: server_id.into(),
        ip: ip.into(),
        public_key: public_key.clone(),
    })
}

pub fn server_revoke(server_id: &str) -> Result<EntryBody, KindError> {
    if !server_id_ok(server_id) {
        return bad("server_id must be 1-64 chars of [A-Za-z0-9._-]");
    }
    Ok(EntryBody::ServerRevoke {
        server_id: server_id.into(),
    })
}

/// Longest break-glass window accepted by the tool.
pub const MAX_BREAK_GLASS_MINUTES: u32 = 240;

pub fn break_glass(server_id: &str, minutes: u32, reason: &str) -> Result<EntryBody, KindError> {
    if !server_id_ok(server_id) {
        return bad("server_id must be 1-64 chars of [A-Za-z0-9._-]");
    }
    if minutes == 0 || minutes > MAX_BREAK_GLASS_MINUTES {
        return bad(format!("minutes must be 1..={MAX_BREAK_GLASS_MINUTES}"));
    }
    if reason.trim().is_empty() {
        return bad("break-glass needs a reason");
    }
    Ok(EntryBody::BreakGlass {
        server_id: server_id.into(),
        minutes,
        reason: reason.into(),
    })
}

/// Who must sign a key-set change: engineers if only engineer members change, else managers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySetChange {
    EngineersOnly,
    Reset,
}

/// A `key_set` replacing the one in force (set_version + 1) and who must sign it.
pub fn key_set(
    view: &LogView,
    members: Vec<KeySetMember>,
) -> Result<(EntryBody, KeySetChange), KindError> {
    let (version, current) = view.key_set().map_err(|e| KindError::Bad(e.to_string()))?;
    let non_eng = |ms: &[KeySetMember]| {
        let mut v: Vec<_> = ms
            .iter()
            .filter(|m| m.role != Role::Engineer)
            .cloned()
            .map(|m| {
                (
                    m.id,
                    format!("{:?}", m.role),
                    format!("{:?}", m.alg),
                    m.public_key.0,
                )
            })
            .collect();
        v.sort();
        v
    };
    for r in [Role::StagingRunner, Role::WatcherOff] {
        if !members.iter().any(|m| m.role == r) {
            return bad(format!("the key set must keep a {r:?} member"));
        }
    }
    let change = if non_eng(current) == non_eng(&members) {
        KeySetChange::EngineersOnly
    } else {
        KeySetChange::Reset
    };
    Ok((
        EntryBody::KeySet {
            set_version: version + 1,
            members,
        },
        change,
    ))
}

/// a build manifest's `trust_root_sha256` is the SHA-256 of the log's trust-root FILE as committed
/// (`release/trust-root*.sha256`: the root's 64 lowercase hex and one "\n"), not the root value itself.
pub fn trust_root_file_sha256(root: &Hash32) -> Hash32 {
    Hash32::of(crate::genesis::trust_root_file(root).as_bytes())
}
