//! End-to-end tests over a local store. Test keys are derived at test time from SHA-256 of fixed
//! labels: nothing secret-shaped is committed.

use std::path::PathBuf;

use pb_formats::releaselog::{EntryBody, KeySetMember, LogEntry, Pcrs, Role, SigAlg, SwitchScope};
use pb_formats::{B64u, Hash32};

use crate::draft::{self, DraftError};
use crate::genesis;
use crate::keys::{self, ExternalSigner, KeyError, Signer, SoftwareKey};
use crate::kinds;
use crate::log::LogView;
use crate::publish::{publish, PublishError, Published};
use crate::store::{LocalStore, ObjectStore, Put, StoreError};

const T0: i64 = 1_767_225_600_000;

fn key(label: &str) -> SoftwareKey {
    let seed: [u8; 32] = hex::decode(Hash32::of(label.as_bytes()).0)
        .unwrap()
        .try_into()
        .unwrap();
    SoftwareKey::from_seed(label, &seed).unwrap()
}

struct Team {
    keys: Vec<(SoftwareKey, Role)>,
}

impl Team {
    fn new() -> Self {
        let roles = [
            ("engineer-1", Role::Engineer),
            ("engineer-2", Role::Engineer),
            ("engineer-3", Role::Engineer),
            ("manager-1", Role::Manager),
            ("manager-2", Role::Manager),
            ("manager-3", Role::Manager),
            ("staging-runner", Role::StagingRunner),
            ("watcher-off", Role::WatcherOff),
        ];
        Team {
            keys: roles.iter().map(|(id, r)| (key(id), *r)).collect(),
        }
    }
    fn members(&self) -> Vec<KeySetMember> {
        self.keys
            .iter()
            .map(|(k, r)| KeySetMember {
                id: k.id().into(),
                role: *r,
                alg: SigAlg::MlDsa65,
                public_key: B64u::encode(k.public_key()),
            })
            .collect()
    }
    fn k(&self, id: &str) -> &SoftwareKey {
        &self.keys.iter().find(|(k, _)| k.id() == id).unwrap().0
    }
    fn sign(&self, e: &mut LogEntry, ids: &[&str]) {
        let members = self.members();
        for id in ids {
            draft::add_signature(e, self.k(id), &members).unwrap();
        }
    }
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("caphub-release-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn pcrs() -> Pcrs {
    Pcrs {
        pcr0: "a".repeat(96),
        pcr1: "b".repeat(96),
        pcr2: "c".repeat(96),
    }
}

fn release_body() -> EntryBody {
    EntryBody::Release {
        component: "box".into(),
        version: "0.1.0".into(),
        commit: "0".repeat(40),
        source_sha256: Hash32::of(b"source"),
        images: vec![],
        pcrs: Some(pcrs()),
        build_record: None,
        // every box release past ceiling 0 (any fixture log) names its config and box-main.
        box_config_sha256: Some(Hash32::of(b"box config")),
        box_main: Some(box_main()),
    }
}

/// A log with its genesis published; returns (store, trust root).
fn genesis_log(t: &Team, name: &str) -> (LocalStore, Hash32) {
    let store = LocalStore::open(&tmp(name)).unwrap();
    let mut g = genesis::draft(t.members(), T0).unwrap();
    t.sign(&mut g, &["manager-1", "manager-2"]);
    let root = genesis::check(&g).unwrap();
    assert!(matches!(
        publish(&store, &root, &g).unwrap(),
        Published::Landed { seq: 1, .. }
    ));
    (store, root)
}

#[test]
fn genesis_needs_its_own_managers_and_both_robot_roles() {
    // staging_runner and watcher_off are required
    let t = Team::new();
    for missing in [Role::StagingRunner, Role::WatcherOff] {
        let m: Vec<_> = t
            .members()
            .into_iter()
            .filter(|m| m.role != missing)
            .collect();
        assert!(
            matches!(genesis::draft(m, T0), Err(genesis::GenesisError::MissingRole(r)) if r == missing)
        );
    }
    let mut g = genesis::draft(t.members(), T0).unwrap();
    assert_eq!(g.log_id.0.len(), 64);
    assert_ne!(
        g.log_id,
        genesis::draft(t.members(), T0).unwrap().log_id,
        "a fresh random log_id"
    );
    t.sign(&mut g, &["manager-1"]);
    assert!(genesis::check(&g).is_err(), "one manager is not enough");
    let mut only_eng = g.clone();
    only_eng.signatures.clear();
    t.sign(&mut only_eng, &["engineer-1", "engineer-2"]);
    assert!(
        genesis::check(&only_eng).is_err(),
        "engineers cannot sign entry 1"
    );
    t.sign(&mut g, &["manager-2"]);
    let root = genesis::check(&g).unwrap();
    assert_eq!(root, draft::stored_hash(&g).unwrap());
    let file = genesis::trust_root_file(&root);
    assert_eq!(file.len(), 65);
    assert!(
        file.ends_with('\n')
            && file[..64]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    let dir = tmp("trust-root");
    let p = dir.join("trust-root.dev.sha256");
    genesis::write_trust_root(&p, &root).unwrap();
    assert!(
        genesis::write_trust_root(&p, &root).is_err(),
        "never overwritten"
    );
}

#[test]
fn publish_release_and_rerun_is_idempotent() {
    let t = Team::new();
    let (store, root) = genesis_log(&t, "publish");
    let view = LogView::read(&store, &root).unwrap();
    assert_eq!(view.head().unwrap().0, 1);
    let mut e = draft::next(&view, release_body(), T0 + 1).unwrap();
    t.sign(&mut e, &["engineer-1"]);
    assert!(
        matches!(publish(&store, &root, &e), Err(PublishError::Invalid(_))),
        "2 of 3 engineers needed"
    );
    t.sign(&mut e, &["engineer-3"]);
    let Published::Landed { key, seq, .. } = publish(&store, &root, &e).unwrap() else {
        panic!()
    };
    assert_eq!((key.as_str(), seq), ("entries/000000000002.json", 2));
    // Running it again finds it landed and uploads nothing.
    let Published::Landed { key: again, .. } = publish(&store, &root, &e).unwrap() else {
        panic!()
    };
    assert_eq!(again, key);
    // cli-verify's reader agrees.
    let report = pb_releaselog::verify_log(
        &caphub_verify::source::read_mirror(store.dir()).unwrap(),
        &root,
    )
    .unwrap();
    assert_eq!(report.head_seq, 2);
    assert_eq!(report.alarms_total, 0);
}

/// A store where someone else writes first at the next free key.
struct Racing<'a> {
    inner: &'a LocalStore,
    first: std::cell::RefCell<Option<Vec<u8>>>,
}
impl ObjectStore for Racing<'_> {
    fn entry(&self, key: &str) -> Result<pb_releaselog::StoredEntry, StoreError> {
        self.inner.entry(key)
    }
    fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<Put, StoreError> {
        if let Some(other) = self.first.borrow_mut().take() {
            assert_eq!(self.inner.put_if_absent(key, &other)?, Put::Created);
            return Ok(Put::Exists);
        }
        self.inner.put_if_absent(key, bytes)
    }
}

#[test]
fn junk_at_the_free_key_moves_the_same_bytes_on() {
    // on 412 with no valid entry landed, the same bytes go to the next free key
    let t = Team::new();
    let (store, root) = genesis_log(&t, "junk");
    let view = LogView::read(&store, &root).unwrap();
    let mut e = draft::next(&view, release_body(), T0).unwrap();
    t.sign(&mut e, &["engineer-1", "engineer-2"]);
    let racing = Racing {
        inner: &store,
        first: Some(b"{\"junk\":true}".to_vec()).into(),
    };
    let Published::Landed { key, seq, .. } = publish(&racing, &root, &e).unwrap() else {
        panic!()
    };
    assert_eq!(
        (key.as_str(), seq),
        ("entries/000000000003.json", 2),
        "key 2 is junk, seq still 2"
    );
}

#[test]
fn a_valid_entry_landing_first_needs_a_resign() {
    // re-sign (seq and prev_hash) only if a valid entry landed
    let t = Team::new();
    let (store, root) = genesis_log(&t, "resign");
    let view = LogView::read(&store, &root).unwrap();
    let mut theirs = draft::next(
        &view,
        EntryBody::ServerRevoke {
            server_id: "s1".into(),
        },
        T0,
    )
    .unwrap();
    t.sign(&mut theirs, &["engineer-3"]);
    let mut ours = draft::next(&view, release_body(), T0).unwrap();
    t.sign(&mut ours, &["engineer-1", "engineer-2"]);
    let racing = Racing {
        inner: &store,
        first: Some(draft::bytes(&theirs).unwrap()).into(),
    };
    let Published::ResignNeeded { draft: mut rebased } = publish(&racing, &root, &ours).unwrap()
    else {
        panic!()
    };
    assert_eq!(rebased.seq, 3);
    assert!(rebased.signatures.is_empty());
    assert_eq!(rebased.body, ours.body);
    t.sign(&mut rebased, &["engineer-1", "engineer-2"]);
    assert!(matches!(
        publish(&store, &root, &rebased).unwrap(),
        Published::Landed { seq: 3, .. }
    ));
    // The stale signed draft is never uploaded as-is.
    assert!(matches!(
        publish(&store, &root, &ours).unwrap(),
        Published::ResignNeeded { .. }
    ));
}

#[test]
fn a_key_with_only_delete_markers_is_free() {
    // A key holding only delete markers counts as free.
    let t = Team::new();
    let (store, root) = genesis_log(&t, "marker");
    store
        .add_delete_marker("entries/000000000002.json")
        .unwrap();
    let view = LogView::read(&store, &root).unwrap();
    assert_eq!(view.next_key(), "entries/000000000002.json");
    let mut e = draft::next(
        &view,
        EntryBody::OffSwitch {
            scope: SwitchScope::All,
            reason_code: "drill".into(),
        },
        T0,
    )
    .unwrap();
    t.sign(&mut e, &["watcher-off"]);
    let Published::Landed { key, .. } = publish(&store, &root, &e).unwrap() else {
        panic!()
    };
    assert_eq!(key, "entries/000000000002.json");
}

#[test]
fn kind_rules_are_the_readers_rules() {
    // An activation without staging_passed, or before 14 days, is refused before upload.
    let t = Team::new();
    let (store, root) = genesis_log(&t, "kinds");
    let view = LogView::read(&store, &root).unwrap();
    let mut r = draft::next(&view, release_body(), T0).unwrap();
    t.sign(&mut r, &["engineer-1", "engineer-2"]);
    publish(&store, &root, &r).unwrap();
    let view = LogView::read(&store, &root).unwrap();
    let act = EntryBody::Activation {
        release_seq: 2,
        pcr0: "a".repeat(96),
        fast_lane: false,
        reason: None,
    };
    let mut a = draft::next(&view, act, T0).unwrap();
    t.sign(&mut a, &["manager-1", "manager-2"]);
    assert!(matches!(
        publish(&store, &root, &a),
        Err(PublishError::Invalid(_))
    ));
    let mut sp = draft::next(
        &view,
        EntryBody::StagingPassed {
            release_seq: 2,
            report_sha256: Hash32::of(b"report"),
        },
        T0,
    )
    .unwrap();
    t.sign(&mut sp, &["staging-runner"]);
    assert!(matches!(
        publish(&store, &root, &sp).unwrap(),
        Published::Landed { seq: 3, .. }
    ));
    let view = LogView::read(&store, &root).unwrap();
    let mut a = draft::next(
        &view,
        EntryBody::Activation {
            release_seq: 2,
            pcr0: "a".repeat(96),
            fast_lane: false,
            reason: None,
        },
        T0,
    )
    .unwrap();
    t.sign(&mut a, &["manager-1", "manager-2"]);
    match publish(&store, &root, &a) {
        Err(PublishError::Invalid(why)) => assert!(why.contains("14 days"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn add_signature_refuses_what_readers_would() {
    let t = Team::new();
    let members = t.members();
    let mut e = genesis::draft(members.clone(), T0).unwrap();
    let stranger = key("stranger");
    assert!(matches!(
        draft::add_signature(&mut e, &stranger, &members),
        Err(DraftError::NotMember(_))
    ));
    let impostor = SoftwareKey::from_seed("engineer-1", &[7; 32]).unwrap();
    assert!(matches!(
        draft::add_signature(&mut e, &impostor, &members),
        Err(DraftError::WrongKey(_))
    ));
    assert!(matches!(
        draft::add_signature(&mut e, t.k("watcher-off"), &members),
        Err(DraftError::WatcherKeyMisuse)
    ));
    draft::add_signature(&mut e, t.k("manager-2"), &members).unwrap();
    assert!(matches!(
        draft::add_signature(&mut e, t.k("manager-2"), &members),
        Err(DraftError::AlreadySigned(_))
    ));
    draft::add_signature(&mut e, t.k("manager-1"), &members).unwrap();
    assert_eq!(
        e.signatures
            .iter()
            .map(|s| s.signer.as_str())
            .collect::<Vec<_>>(),
        ["manager-1", "manager-2"],
        "sorted"
    );
    // A draft file round-trips byte for byte.
    let p = tmp("draft").join("x.draft.json");
    draft::write(&p, &e).unwrap();
    assert_eq!(draft::read(&p).unwrap(), e);
}

#[test]
fn keygen_writes_two_private_copies_outside_git() {
    // Two private copies, both outside the git checkout.
    let d = tmp("keygen");
    let (a, b) = (d.join("engineer-1.key"), d.join("usb-engineer-1.key"));
    let k = keys::keygen("engineer-1", &a, &b).unwrap();
    for p in [&a, &b] {
        assert_eq!(SoftwareKey::load(p).unwrap().public_key(), k.public_key());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    assert!(matches!(
        keys::keygen("engineer-1", &a, &d.join("other.key")),
        Err(KeyError::Exists(_))
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(SoftwareKey::load(&a), Err(KeyError::TooOpen(_))));
    }
    let repo = tmp("in-git");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(repo.join("sub")).unwrap();
    assert!(matches!(
        keys::keygen("engineer-1", &repo.join("sub/k.key"), &d.join("k2.key")),
        Err(KeyError::InGitTree(..))
    ));
    assert!(
        !d.join("k2.key").exists(),
        "nothing written when one path is refused"
    );
}

#[test]
fn external_signer_output_is_checked() {
    let k = key("engineer-1");
    let msg = b"signing bytes";
    let good = B64u::encode(&k.sign(msg).unwrap()).0;
    let ext = |script: String| ExternalSigner {
        id: "engineer-1".into(),
        alg: SigAlg::MlDsa65,
        public_key: k.public_key().to_vec(),
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script],
        timeout: std::time::Duration::from_secs(5),
    };
    let s = ext(format!("cat >/dev/null; printf '%s\\n' {good}"));
    assert!(keys::sign_checked(&s, SigAlg::MlDsa65, k.public_key(), msg).is_ok());
    // A valid signature over other bytes, garbage, or a failing device.
    let other = B64u::encode(&k.sign(b"other").unwrap()).0;
    for script in [
        format!("cat >/dev/null; echo {other}"),
        "cat >/dev/null; echo AAAA".into(),
    ] {
        assert!(matches!(
            keys::sign_checked(&ext(script), SigAlg::MlDsa65, k.public_key(), msg),
            Err(KeyError::BadSignature(_))
        ));
    }
    assert!(matches!(
        ext("cat >/dev/null; exit 3".into()).sign(msg),
        Err(KeyError::External { .. })
    ));
    assert!(matches!(
        ext("cat >/dev/null; echo a; echo b".into()).sign(msg),
        Err(KeyError::External { .. })
    ));
}

// ---------------------------------------------------------------- pins

#[test]
fn eip55_vectors_and_anchor_pins() {
    use crate::pins::{anchor_pin, eip55, Env};
    // The examples from EIP-55 itself.
    for a in [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ] {
        assert_eq!(
            eip55(&a.to_ascii_lowercase().replace("0X", "0x")).unwrap(),
            a
        );
        let p = anchor_pin(Env::Dev, a).unwrap();
        assert_eq!(
            (p.deployments[0].chain_id, p.log_id.as_str()),
            (80002, "pb-ledger-dev")
        );
    }
    assert!(
        anchor_pin(Env::Prod, "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").is_err(),
        "not checksummed"
    );
    assert!(
        anchor_pin(Env::Prod, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD").is_err(),
        "one wrong case"
    );
    assert!(anchor_pin(Env::Prod, "0x0000000000000000000000000000000000000000").is_err());
    assert!(eip55("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").is_err());
    assert_eq!(Env::Prod.chain_id(), 137);
    assert_eq!(Env::Local.chain_id(), 31337);
    assert_eq!(Env::Staging.anchor_file(), "ledger-anchor.staging.json");
}

#[test]
fn root_key_pin_from_raw_or_kms_spki() {
    use crate::pins::{file_bytes, root_key_pin, Env};
    let k = key("ledger root");
    let raw = k.public_key().to_vec();
    let mut spki = vec![
        0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
        0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
    ];
    spki.extend(&raw);
    let arn = "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-0000-0000-000000000000";
    let a = root_key_pin(Env::Dev, &raw, arn).unwrap();
    let b = root_key_pin(Env::Dev, &spki, arn).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.keys[0].root_key_id, Hash32::of(&raw));
    assert_eq!(a.log_id, "pb-ledger-dev");
    // cli-verify's check: a raw ML-DSA-65 key whose hash is root_key_id.
    assert_eq!(
        a.keys[0].public_key.decode().unwrap().len(),
        pb_releaselog::ML_DSA_65_PUBLIC_KEY_LEN
    );
    let mut wrong_oid = spki.clone();
    wrong_oid[16] = 0x11; // ML-DSA-44
    assert!(root_key_pin(Env::Dev, &wrong_oid, arn).is_err());
    assert!(root_key_pin(Env::Dev, &raw[1..], arn).is_err());
    assert!(root_key_pin(Env::Dev, &raw, "arn:aws:s3:::bucket").is_err());
    let f = file_bytes(&a);
    assert!(f.ends_with(b"\n"));
    let back: pb_formats::ledger::LedgerRootKeyPin = serde_json::from_slice(&f).unwrap();
    assert_eq!(back, a);
}

// ---------------------------------------------------------------- kinds

const ARN1: &str = "arn:aws:kms:eu-central-1:111122223333:key/1111aaaa-0000-0000-0000-000000000001";
const ARN2: &str = "arn:aws:kms:eu-central-1:111122223333:key/mrk-2222bbbb000000000000000000000002";

/// A box config draft for `log` with this mode A list; `dev` uses a short GOVERNANCE lock.
fn cfg_draft(log: &str, arns: &[&str]) -> Vec<u8> {
    let lock = if log == "prod" {
        serde_json::json!({"mode": "COMPLIANCE", "years": 10})
    } else {
        serde_json::json!({"mode": "GOVERNANCE", "days": 1})
    };
    serde_json::to_vec_pretty(&serde_json::json!({
        "log": log,
        "served_keys_host": "keys.example",
        "openbao_ca_pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        "rulebook_mode_a_kms_arns": arns,
        "aws": {"region": "eu-central-1", "signing_bucket_lock": lock, "roots_pem": amazon_roots_pem()},
        // pb_releaselog::box_config_refusal off the dev-only root: this log's root, the
        // AWS Nitro root and Amazon Root CA 1-4 (tests use the test log root Hash32::of(b"root")).
        "release_log_trust_root_sha256": Hash32::of(b"root").0,
        "attestation": {"root_pem": NITRO_ROOT_PEM},
    }))
    .unwrap()
}

/// The committed `dev` box config every test manifest was built from.
fn dev_cfg() -> Vec<u8> {
    crate::relfiles::write_box_config(&cfg_draft("dev", &[ARN1]), crate::kinds::LogName::Dev, None)
        .unwrap()
}

fn manifest(image: &str, root: &Hash32) -> pb_formats::releaselog::BuildManifest {
    pb_formats::releaselog::BuildManifest {
        v: 1,
        image: image.into(),
        log: "dev".into(),
        commit: "1".repeat(40),
        trust_root_sha256: crate::kinds::trust_root_file_sha256(root),
        input_fingerprint: Hash32::of(image.as_bytes()),
        docker_image_id: format!("sha256:{}", Hash32::of(format!("img {image}").as_bytes()).0),
        pcrs: pcrs(),
        tools: vec![],
        box_config_sha256: Hash32::of(&dev_cfg()),
        rulebook_mode_a_kms_arns: vec![ARN1.into()],
    }
}

#[test]
fn release_from_manifests() {
    use crate::kinds::{release, LogName, ReleaseInput};
    let root = Hash32::of(b"root");
    let ms = vec![manifest("box", &root), manifest("door", &root)];
    let cfg = dev_cfg();
    let input =
        |ms: &[pb_formats::releaselog::BuildManifest], enclave: Option<&'static str>, log| {
            release(&ReleaseInput {
                component: "box",
                version: "0.1.0",
                source_sha256: Hash32::of(b"src"),
                manifests: ms,
                enclave_image: enclave,
                build_record: None,
                log,
                trust_root: &root,
                box_config: &cfg,
                previous_mode_a: None,
                box_main: Some(box_main()),
            })
        };
    let EntryBody::Release {
        images,
        pcrs: p,
        commit,
        ..
    } = input(&ms, Some("box"), LogName::Dev).unwrap()
    else {
        panic!()
    };
    assert_eq!(images.len(), 2);
    assert_eq!(images[0].digest, ms[0].docker_image_id);
    assert_eq!(p, Some(pcrs()));
    assert_eq!(commit, "1".repeat(40));
    assert!(
        input(&ms, Some("box"), LogName::Prod).is_err(),
        "built for the dev log"
    );
    assert!(input(&ms, Some("ghost"), LogName::Dev).is_err());
    let mut other_root = ms.clone();
    other_root[1].trust_root_sha256 = Hash32::of(b"other");
    assert!(
        input(&other_root, None, LogName::Dev).is_err(),
        "built with another trust root"
    );
    // the root value itself (the earlier reading) is refused too.
    let mut root_value = ms.clone();
    root_value[0].trust_root_sha256 = root.clone();
    assert!(input(&root_value, None, LogName::Dev).is_err());
    let mut mixed = ms.clone();
    mixed[1].commit = "2".repeat(40);
    assert!(input(&mixed, None, LogName::Dev).is_err());
    let mut bad_digest = ms.clone();
    bad_digest[0].docker_image_id = bad_digest[0].docker_image_id.to_uppercase();
    assert!(input(&bad_digest, None, LogName::Dev).is_err());
    let mut debug = ms.clone();
    debug[0].pcrs.pcr0 = "0".repeat(96);
    assert!(
        input(&debug, Some("box"), LogName::Dev).is_err(),
        "a debug-mode enclave"
    );
    assert!(input(&[], None, LogName::Dev).is_err());
}

#[test]
fn scopes_and_simple_kinds() {
    use crate::kinds::*;
    assert_eq!(parse_scope("all"), Ok(SwitchScope::All));
    assert!(matches!(
        parse_scope("exchange:bybit"),
        Ok(SwitchScope::Exchange { .. })
    ));
    let h = Hash32::of(b"t").0;
    assert!(matches!(
        parse_scope(&format!("tenant:{h}")),
        Ok(SwitchScope::Tenant { .. })
    ));
    assert!(matches!(
        parse_scope(&format!("identity:{h}")),
        Ok(SwitchScope::Identity { .. })
    ));
    assert!(matches!(
        parse_scope(&format!("account:{h}")),
        Ok(SwitchScope::Account { .. })
    ));
    assert!(matches!(
        parse_scope(&format!("box-version:{}", "a".repeat(96))),
        Ok(SwitchScope::BoxVersion { .. })
    ));
    for bad in [
        "",
        "all:x",
        "exchange:kraken",
        "tenant:ABC",
        &format!("tenant:{}", h.to_uppercase()),
        "box-version:abc",
        &format!("box-version:{}", "0".repeat(96)),
        "everything",
    ] {
        assert!(parse_scope(bad).is_err(), "{bad}");
    }
    assert!(off_switch(SwitchScope::All, "key_compromise").is_ok());
    assert!(
        off_switch(SwitchScope::All, "Tenant Acme lost a key").is_err(),
        "no free text in the public log"
    );
    assert!(server_enroll("host-1", "203.0.113.7", &B64u::encode(b"pk")).is_ok());
    assert!(server_enroll("host-1", "203.0.113.007", &B64u::encode(b"pk")).is_err());
    assert!(server_enroll("host 1", "203.0.113.7", &B64u::encode(b"pk")).is_err());
    assert!(break_glass("host-1", 30, "disk full").is_ok());
    assert!(break_glass("host-1", 0, "x").is_err());
    assert!(break_glass("host-1", 10_000, "x").is_err());
    assert!(break_glass("host-1", 30, " ").is_err());
}

#[test]
fn activation_and_key_set_from_the_log() {
    use crate::kinds::*;
    let t = Team::new();
    let (store, root) = genesis_log(&t, "kinds-log");
    let view = LogView::read(&store, &root).unwrap();
    assert!(
        activation(&view, 2, false, None).is_err(),
        "no such release"
    );
    let mut r = draft::next(&view, release_body(), T0).unwrap();
    t.sign(&mut r, &["engineer-1", "engineer-2"]);
    publish(&store, &root, &r).unwrap();
    let view = LogView::read(&store, &root).unwrap();
    assert!(
        activation(&view, 2, false, None).is_err(),
        "staging not passed"
    );
    assert!(release_ref(&view, RefKind::RunStaging, 2).is_ok());
    assert!(
        release_ref(&view, RefKind::RunStaging, 1).is_err(),
        "seq 1 is the key set"
    );
    let mut sp = draft::next(&view, staging_passed_body(&view, 2, b"report").unwrap(), T0).unwrap();
    t.sign(&mut sp, &["staging-runner"]);
    publish(&store, &root, &sp).unwrap();
    let view = LogView::read(&store, &root).unwrap();
    let EntryBody::Activation { pcr0, .. } = activation(&view, 2, false, None).unwrap() else {
        panic!()
    };
    assert_eq!(pcr0, pcrs().pcr0, "PCR0 from the release entry");
    assert!(
        activation(&view, 2, true, None).is_err(),
        "fast lane needs a reason"
    );
    assert!(activation(&view, 2, true, Some("CVE fix".into())).is_ok());
    // Key sets: an engineer rotation vs a reset; robot roles must stay.
    let mut ms = t.members();
    ms[0].public_key = B64u::encode(key("engineer-1 new").public_key());
    let (body, change) = key_set(&view, ms.clone()).unwrap();
    assert_eq!(change, KeySetChange::EngineersOnly);
    assert!(matches!(body, EntryBody::KeySet { set_version: 2, .. }));
    let mut reset = ms.clone();
    reset[3].public_key = B64u::encode(key("manager-1 new").public_key());
    assert_eq!(key_set(&view, reset).unwrap().1, KeySetChange::Reset);
    let no_runner: Vec<_> = ms
        .into_iter()
        .filter(|m| m.role != Role::StagingRunner)
        .collect();
    assert!(key_set(&view, no_runner).is_err());
    // And the engineer rotation lands with 2 engineers, as readers require.
    let mut ks = draft::next(&view, body, T0).unwrap();
    t.sign(&mut ks, &["engineer-2", "engineer-3"]);
    assert!(matches!(
        publish(&store, &root, &ks).unwrap(),
        Published::Landed { .. }
    ));
    assert_eq!(
        LogView::read(&store, &root).unwrap().key_set().unwrap().0,
        2
    );
}

#[test]
fn spki_prefix_matches_aws_lc_rs_der() {
    // The hand-written ML-DSA-65 SPKI prefix in pins.rs against aws-lc-rs's own DER encoding.
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[9; 32]).unwrap();
    let der = kp.public_key().as_der().unwrap();
    let raw = crate::pins::raw_ml_dsa_65(der.as_ref()).unwrap();
    assert_eq!(raw, kp.public_key().as_ref());
}

// ---------------------------------------------------------------- the command line

#[derive(clap::Parser, Debug)]
struct Cli {
    #[command(subcommand)]
    c: crate::cli::SignCmd,
}

fn sign(args: &[&str]) -> Result<(), (u8, String)> {
    use clap::Parser;
    let mut full = vec!["caphub-sign"];
    full.extend_from_slice(args);
    let cli = Cli::try_parse_from(full).map_err(|e| (99, e.to_string()))?;
    crate::cli::run_for_test(cli.c)
}

fn hash_of(p: &std::path::Path) -> String {
    draft::summary(&draft::read(p).unwrap()).1 .0
}

fn sign_owned(v: Vec<String>) -> Result<(), (u8, String)> {
    sign(&v.iter().map(String::as_str).collect::<Vec<_>>())
}

#[test]
fn cli_definition_is_consistent() {
    use clap::CommandFactory;
    Cli::command().debug_assert();
}

#[test]
fn cli_dev_genesis_to_off_switch() {
    let d = tmp("cli");
    let s = |p: &str| d.join(p).display().to_string();
    let roles = [
        ("engineer-1", "engineer"),
        ("engineer-2", "engineer"),
        ("manager-1", "manager"),
        ("manager-2", "manager"),
        ("staging-runner", "staging_runner"),
        ("watcher-off", "watcher_off"),
    ];
    let mut members = Vec::new();
    for (id, role) in roles {
        sign(&[
            "keygen",
            "--id",
            id,
            "--role",
            role,
            "--out",
            &s(&format!("{id}.key")),
            "--backup",
            &s(&format!("{id}.usb.key")),
        ])
        .unwrap();
        let k = SoftwareKey::load(&d.join(format!("{id}.key"))).unwrap();
        let role: Role = serde_json::from_value(serde_json::Value::String(role.into())).unwrap();
        members.push(KeySetMember {
            id: id.into(),
            role,
            alg: SigAlg::MlDsa65,
            public_key: B64u::encode(k.public_key()),
        });
    }
    std::fs::write(
        d.join("members.json"),
        serde_json::to_vec(&members).unwrap(),
    )
    .unwrap();
    sign(&[
        "genesis",
        "--members",
        &s("members.json"),
        "--out",
        &s("g.json"),
    ])
    .unwrap();
    std::fs::create_dir_all(d.join("log")).unwrap();
    for m in ["manager-1", "manager-2"] {
        let h = hash_of(&d.join("g.json"));
        sign(&[
            "add",
            "--draft",
            &s("g.json"),
            "--expect-signing-sha256",
            &h,
            "--store",
            &s("log"),
            "--key",
            &s(&format!("{m}.key")),
        ])
        .unwrap();
    }
    sign(&[
        "genesis-finish",
        "--log",
        "dev",
        "--draft",
        &s("g.json"),
        "--trust-root-out",
        &s("trust-root.dev.sha256"),
    ])
    .unwrap();
    let root = std::fs::read_to_string(d.join("trust-root.dev.sha256"))
        .unwrap()
        .trim()
        .to_string();
    let log: Vec<String> = vec![
        "--store".into(),
        s("log"),
        "--trust-root".into(),
        root.clone(),
    ];
    let with = |a: &[&str]| -> Vec<String> {
        a.iter()
            .map(|x| x.to_string())
            .chain(log.iter().cloned())
            .collect()
    };
    let draft_args = |out: &str, kind: &[&str]| -> Vec<String> {
        ["draft", "--out", out]
            .iter()
            .map(|x| x.to_string())
            .chain(log.iter().cloned())
            .chain(kind.iter().map(|x| x.to_string()))
            .collect()
    };
    sign_owned(with(&[
        "publish",
        "--draft",
        &s("g.json"),
        "--resign-out",
        &s("g.resign.json"),
    ]))
    .unwrap();
    // An off switch signed by the watcher's key.
    sign_owned(draft_args(
        &s("off.json"),
        &["off", "--scope", "all", "--reason-code", "drill"],
    ))
    .map(|_| ())
    .unwrap_or_else(|e| panic!("{e:?}"));
    let e = sign_owned(draft_args(
        &s("off2.json"),
        &["off", "--scope", "tenant:XYZ", "--reason-code", "drill"],
    ))
    .unwrap_err();
    assert_eq!(
        e.0,
        crate::cli::EXIT_REFUSED,
        "malformed scope refused: {e:?}"
    );
    let e = sign_owned(with(&["check", "--draft", &s("off.json")])).unwrap_err();
    assert_eq!(e.0, crate::cli::EXIT_REFUSED, "unsigned");
    let h = hash_of(&d.join("off.json"));
    sign_owned(with(&[
        "approve",
        "--draft",
        &s("off.json"),
        "--expect-signing-sha256",
        &h,
        "--key",
        &s("watcher-off.key"),
    ]))
    .unwrap();
    sign_owned(with(&["check", "--draft", &s("off.json")])).unwrap();
    sign_owned(with(&[
        "publish",
        "--draft",
        &s("off.json"),
        "--resign-out",
        &s("off.resign.json"),
    ]))
    .unwrap();
    let report = pb_releaselog::verify_log(
        &caphub_verify::source::read_mirror(&d.join("log")).unwrap(),
        &Hash32(root.clone()),
    )
    .unwrap();
    assert_eq!(report.head_seq, 2);
    assert_eq!(report.switched_off, vec![SwitchScope::All]);
    // Nothing is ever overwritten.
    assert!(sign_owned(draft_args(&s("off.json"), &["on", "--scope", "all"])).is_err());
}

// ---------------------------------------------------------------- review regressions

#[test]
fn the_same_content_with_other_signatures_is_already_landed() {
    // test review #1: never publish one content twice (readers compare signing bytes)
    let t = Team::new();
    let (store, root) = genesis_log(&t, "same-content");
    let view = LogView::read(&store, &root).unwrap();
    let mut two = draft::next(&view, kinds::break_glass("s1", 30, "disk").unwrap(), T0).unwrap();
    t.sign(&mut two, &["engineer-1", "engineer-2"]);
    let mut three = two.clone();
    t.sign(&mut three, &["engineer-3"]);
    assert!(matches!(
        publish(&store, &root, &three).unwrap(),
        Published::Landed { seq: 2, .. }
    ));
    let Published::Landed { seq, key, .. } = publish(&store, &root, &two).unwrap() else {
        panic!("must not ask to re-sign")
    };
    assert_eq!((seq, key.as_str()), (2, "entries/000000000002.json"));
    assert_eq!(
        LogView::read(&store, &root).unwrap().head().unwrap().0,
        2,
        "nothing published twice"
    );
}

/// Counts PUTs and answers 412 to every one, writing junk.
/// Answers 412 to the first `taken` PUTs (writing junk there first, as a racing writer would),
/// then lets PUTs through; counts PUTs and reads of each key.
struct Taken<'a> {
    inner: &'a LocalStore,
    taken: usize,
    puts: std::cell::Cell<usize>,
    reads: std::cell::RefCell<std::collections::BTreeMap<String, usize>>,
}
impl ObjectStore for Taken<'_> {
    fn entry(&self, key: &str) -> Result<pb_releaselog::StoredEntry, StoreError> {
        *self.reads.borrow_mut().entry(key.to_string()).or_default() += 1;
        self.inner.entry(key)
    }
    fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<Put, StoreError> {
        self.puts.set(self.puts.get() + 1);
        if self.puts.get() <= self.taken {
            self.inner.put_if_absent(key, b"junk")?;
            return Ok(Put::Exists);
        }
        self.inner.put_if_absent(key, bytes)
    }
}

#[test]
fn junk_never_blocks_publishing_and_key_sets_are_never_rebased() {
    // no retry cap; after each 412 the publisher reads on from the colliding key.
    let t = Team::new();
    let (store, root) = genesis_log(&t, "bound");
    let view = LogView::read(&store, &root).unwrap();
    let mut e = draft::next(
        &view,
        kinds::off_switch(SwitchScope::All, "emergency").unwrap(),
        T0,
    )
    .unwrap();
    t.sign(&mut e, &["watcher-off"]);
    let s = Taken {
        inner: &store,
        taken: 40,
        puts: 0.into(),
        reads: Default::default(),
    };
    let Published::Landed { key, seq, .. } = publish(&s, &root, &e).unwrap() else {
        panic!()
    };
    assert_eq!(
        (key.as_str(), seq),
        ("entries/000000000042.json", 2),
        "past 40 junk keys"
    );
    assert_eq!(s.puts.get(), 41);
    let reads = s.reads.borrow();
    assert_eq!(
        reads["entries/000000000001.json"], 1,
        "never read from key 1 again"
    );
    assert!(
        reads.values().all(|n| *n <= 3),
        "each key read a bounded number of times: {reads:?}"
    );
    // A key set whose base moved is drafted again, never rebased onto another key set.
    let (store, root) = genesis_log(&t, "ks-stale");
    let view = LogView::read(&store, &root).unwrap();
    let (body, _) = kinds::key_set(&view, t.members()).unwrap();
    let mut ks = draft::next(&view, body, T0).unwrap();
    t.sign(&mut ks, &["manager-1", "manager-2"]);
    let mut other = draft::next(&view, kinds::server_revoke("s1").unwrap(), T0).unwrap();
    t.sign(&mut other, &["engineer-1"]);
    publish(&store, &root, &other).unwrap();
    assert!(matches!(
        publish(&store, &root, &ks),
        Err(PublishError::KeySetStale)
    ));
}

#[test]
fn genesis_goes_only_into_an_empty_bucket() {
    let t = Team::new();
    let (store, _) = genesis_log(&t, "genesis-nonempty");
    let mut g = genesis::draft(t.members(), T0).unwrap();
    t.sign(&mut g, &["manager-1", "manager-2"]);
    let root = genesis::check(&g).unwrap();
    assert!(matches!(
        publish(&store, &root, &g),
        Err(PublishError::Invalid(_))
    ));
    // Junk only is still not empty.
    let junky = LocalStore::open(&tmp("genesis-junk")).unwrap();
    junky
        .put_if_absent("entries/000000000001.json", b"junk")
        .unwrap();
    assert!(matches!(
        publish(&junky, &root, &g),
        Err(PublishError::Invalid(_))
    ));
    // Publishing genesis twice into its own log is idempotent.
    let fresh = LocalStore::open(&tmp("genesis-twice")).unwrap();
    assert!(matches!(
        publish(&fresh, &root, &g).unwrap(),
        Published::Landed { seq: 1, .. }
    ));
    assert!(matches!(
        publish(&fresh, &root, &g).unwrap(),
        Published::Landed { seq: 1, .. }
    ));
}

#[test]
fn add_binds_the_draft_to_the_log_and_to_what_was_reviewed() {
    // security review B1
    let t = Team::new();
    let d = tmp("cli-bind");
    let (store, root) = genesis_log(&t, "cli-bind-log");
    for id in ["engineer-1", "engineer-2", "engineer-3", "manager-1"] {
        let p = d.join(format!("{id}.key"));
        let seed: [u8; 32] = hex::decode(Hash32::of(id.as_bytes()).0)
            .unwrap()
            .try_into()
            .unwrap();
        let k = SoftwareKey::from_seed(id, &seed).unwrap();
        let f = serde_json::json!({"v":1,"id":id,"alg":"ml-dsa65","seed":B64u::encode(&seed),"public_key":B64u::encode(k.public_key())});
        std::fs::write(&p, serde_json::to_vec(&f).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let s = |p: &str| d.join(p).display().to_string();
    let log = [
        "--store".to_string(),
        store.dir().display().to_string(),
        "--trust-root".into(),
        root.0.clone(),
    ];
    let add = |draft: &str, key: &str, hash: &str| {
        let mut a: Vec<String> = [
            "add",
            "--draft",
            draft,
            "--expect-signing-sha256",
            hash,
            "--key",
            key,
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        a.extend(log.iter().cloned());
        sign_owned(a)
    };
    let view = LogView::read(&store, &root).unwrap();
    let e = draft::next(&view, kinds::server_revoke("s1").unwrap(), T0).unwrap();
    draft::write(&d.join("r.json"), &e).unwrap();
    let h = hash_of(&d.join("r.json"));
    // A hash that is not the reviewed one: nothing signed.
    let r = add(&s("r.json"), &s("engineer-1.key"), &Hash32::of(b"other").0).unwrap_err();
    assert_eq!(r.0, crate::cli::EXIT_REFUSED);
    assert!(draft::read(&d.join("r.json"))
        .unwrap()
        .signatures
        .is_empty());
    add(&s("r.json"), &s("engineer-1.key"), &h).unwrap();
    // The body swapped after engineer-1 signed: engineer-2 refuses to co-sign.
    let mut swapped = draft::read(&d.join("r.json")).unwrap();
    swapped.body = EntryBody::OnSwitch {
        scope: SwitchScope::All,
    };
    draft::write(&d.join("r.json"), &swapped).unwrap();
    let r = add(
        &s("r.json"),
        &s("engineer-2.key"),
        &hash_of(&d.join("r.json")),
    )
    .unwrap_err();
    assert_eq!(r.0, crate::cli::EXIT_REFUSED, "{r:?}");
    // A stale draft (another entry landed) is not signed.
    let stale = draft::next(&view, kinds::server_revoke("s2").unwrap(), T0).unwrap();
    let mut landed = draft::next(&view, kinds::server_revoke("s3").unwrap(), T0).unwrap();
    t.sign(&mut landed, &["engineer-3"]);
    publish(&store, &root, &landed).unwrap();
    draft::write(&d.join("stale.json"), &stale).unwrap();
    let r = add(
        &s("stale.json"),
        &s("engineer-3.key"),
        &hash_of(&d.join("stale.json")),
    )
    .unwrap_err();
    assert_eq!(r.0, crate::cli::EXIT_REFUSED, "{r:?}");
    // An entry 1 is never signed for a bucket that already holds a log.
    let mut forged = genesis::draft(t.members(), T0).unwrap();
    forged.log_id = view.log_id().unwrap().clone();
    draft::write(&d.join("g.json"), &forged).unwrap();
    let g1 = |extra: &[&str]| {
        let mut a: Vec<String> = [
            "add",
            "--draft",
            &s("g.json"),
            "--expect-signing-sha256",
            &hash_of(&d.join("g.json")),
            "--key",
            &s("manager-1.key"),
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        a.extend(extra.iter().map(|x| x.to_string()));
        sign_owned(a)
    };
    let store_dir = store.dir().display().to_string();
    let r = g1(&["--store", &store_dir]).unwrap_err();
    assert_eq!(r.0, crate::cli::EXIT_REFUSED, "{r:?}");
    // Entry 1 is never signed without the bucket check.
    assert_eq!(g1(&[]).unwrap_err().0, crate::cli::EXIT_ERROR);
    assert_eq!(
        g1(&["--store", &store_dir, "--trust-root", &root.0])
            .unwrap_err()
            .0,
        crate::cli::EXIT_ERROR
    );
    assert!(draft::read(&d.join("g.json"))
        .unwrap()
        .signatures
        .is_empty());
}

#[test]
fn resign_drafts_and_trust_roots_on_the_command_line() {
    let t = Team::new();
    let d = tmp("cli-resign");
    let s = |p: &str| d.join(p).display().to_string();
    let (store, root) = genesis_log(&t, "cli-resign-log");
    let view = LogView::read(&store, &root).unwrap();
    let mut ours = draft::next(&view, kinds::server_revoke("s1").unwrap(), T0).unwrap();
    t.sign(&mut ours, &["engineer-1"]);
    let mut theirs = draft::next(&view, kinds::server_revoke("s2").unwrap(), T0).unwrap();
    t.sign(&mut theirs, &["engineer-2"]);
    publish(&store, &root, &theirs).unwrap();
    draft::write(&d.join("ours.json"), &ours).unwrap();
    std::fs::write(d.join("not-a-draft.key"), b"{\"secret\":1}").unwrap();
    let a: Vec<String> = [
        "publish",
        "--draft",
        &s("ours.json"),
        "--resign-out",
        &s("not-a-draft.key"),
        "--store",
        &store.dir().display().to_string(),
        "--trust-root",
        &root.0,
    ]
    .iter()
    .map(|x| x.to_string())
    .collect();
    assert_eq!(
        sign_owned(a).unwrap_err().0,
        crate::cli::EXIT_ERROR,
        "never overwrites a non-draft"
    );
    assert_eq!(
        std::fs::read(d.join("not-a-draft.key")).unwrap(),
        b"{\"secret\":1}"
    );
    draft::write(
        &d.join("resign.json"),
        &draft::rebase(&view, &ours).unwrap(),
    )
    .unwrap();
    let a: Vec<String> = [
        "publish",
        "--draft",
        &s("ours.json"),
        "--resign-out",
        &s("resign.json"),
        "--store",
        &store.dir().display().to_string(),
        "--trust-root",
        &root.0,
    ]
    .iter()
    .map(|x| x.to_string())
    .collect();
    let r = sign_owned(a).unwrap_err();
    assert_eq!(r.0, crate::cli::EXIT_RESIGN, "{r:?}");
    assert_eq!(
        draft::read(&d.join("resign.json")).unwrap().seq,
        3,
        "the newer rebased draft replaced the old one"
    );
    // Trust roots: the file name must match the log; prod only in the ceremony.
    let mut g = genesis::draft(t.members(), T0).unwrap();
    t.sign(&mut g, &["manager-1", "manager-2"]);
    draft::write(&d.join("g.json"), &g).unwrap();
    let fin = |log: &str, out: &str, ceremony: bool| {
        let mut a: Vec<String> = [
            "genesis-finish",
            "--log",
            log,
            "--draft",
            &s("g.json"),
            "--trust-root-out",
            &s(out),
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        if ceremony {
            a.push("--ceremony".into());
        }
        sign_owned(a)
    };
    assert_eq!(
        fin("prod", "trust-root.sha256", false).unwrap_err().0,
        crate::cli::EXIT_REFUSED
    );
    assert_eq!(
        fin("dev", "trust-root.sha256", false).unwrap_err().0,
        crate::cli::EXIT_REFUSED
    );
    assert_eq!(
        fin("prod", "trust-root.dev.sha256", true).unwrap_err().0,
        crate::cli::EXIT_REFUSED
    );
    assert!(!d.join("trust-root.sha256").exists());
    fin("dev", "trust-root.dev.sha256", false).unwrap();
}

#[test]
fn key_files_through_symlinks_and_same_paths() {
    let d = tmp("keys2");
    let repo = tmp("keys2-repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    keys::keygen("engineer-1", &d.join("a.key"), &d.join("b.key")).unwrap();
    // Copy a key into a repo and reach it through a link outside it.
    std::fs::copy(d.join("a.key"), repo.join("k.key")).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(repo.join("k.key"), d.join("link.key")).unwrap();
        assert!(matches!(
            SoftwareKey::load(&d.join("link.key")),
            Err(KeyError::InGitTree(..))
        ));
    }
    // A worktree-style .git FILE counts too.
    let wt = tmp("keys2-wt");
    std::fs::write(wt.join(".git"), b"gitdir: /elsewhere").unwrap();
    assert!(matches!(
        keys::keygen("x", &wt.join("k.key"), &d.join("x.key")),
        Err(KeyError::InGitTree(..))
    ));
    // The same file twice: refused before anything is written.
    let r = keys::keygen("engineer-2", &d.join("same.key"), &d.join("./same.key"));
    assert!(r.is_err());
    assert!(!d.join("same.key").exists());
}

#[test]
fn a_hanging_external_signer_is_stopped() {
    let k = key("engineer-1");
    let s = ExternalSigner {
        id: "engineer-1".into(),
        alg: SigAlg::MlDsa65,
        public_key: k.public_key().to_vec(),
        program: "/bin/sh".into(),
        args: vec!["-c".into(), "sleep 30".into()],
        timeout: std::time::Duration::from_millis(300),
    };
    let t0 = std::time::Instant::now();
    assert!(matches!(s.sign(b"x"), Err(KeyError::External { .. })));
    assert!(t0.elapsed() < std::time::Duration::from_secs(10));
    let big = ExternalSigner {
        args: vec![
            "-c".into(),
            "cat >/dev/null; head -c 100000 /dev/zero".into(),
        ],
        timeout: std::time::Duration::from_secs(5),
        ..s.clone()
    };
    assert!(
        matches!(big.sign(b"x"), Err(KeyError::External { .. })),
        "over-long output is refused, not truncated"
    );
    let empty = ExternalSigner {
        args: vec!["-c".into(), "cat >/dev/null".into()],
        ..big.clone()
    };
    assert!(matches!(empty.sign(b"x"), Err(KeyError::External { .. })));
}

#[test]
fn root_key_pin_needs_the_expected_id() {
    let d = tmp("pin-cli");
    let k = key("ledger root");
    std::fs::write(d.join("pk.bin"), k.public_key()).unwrap();
    let id = Hash32::of(k.public_key()).0;
    let arn = "arn:aws:kms:eu-central-1:111122223333:key/abc";
    let run = |expect: &str, out: &str| {
        sign(&[
            "pin",
            "root-key",
            "--env",
            "dev",
            "--public-key",
            &d.join("pk.bin").display().to_string(),
            "--kms-key-arn",
            arn,
            "--expect-root-key-id",
            expect,
            "--out",
            &d.join(out).display().to_string(),
        ])
    };
    assert_eq!(
        run(&Hash32::of(b"other").0, "ledger-root-key.dev.json")
            .unwrap_err()
            .0,
        crate::cli::EXIT_REFUSED
    );
    assert!(!d.join("ledger-root-key.dev.json").exists());
    assert_eq!(
        run(&id, "ledger-root-key.prod.json").unwrap_err().0,
        crate::cli::EXIT_REFUSED,
        "file named for another env"
    );
    run(&id, "ledger-root-key.dev.json").unwrap();
}

// ---------------------------------------------------------------- deploy/pcr0-allow

#[cfg(unix)]
#[test]
fn pcr0_allow_scripts() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    let d = tmp("pcr0");
    let bin = d.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let exe = |name: &str, body: &str| {
        let p = bin.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    // caphub stub: writes $STUB_CONTENT to --pcr0-allow-out on exit 0/3, exits $STUB_EXIT.
    exe("caphub", "#!/bin/sh\nout=\"\"\nwhile [ $# -gt 0 ]; do [ \"$1\" = --pcr0-allow-out ] && out=$2; shift; done\ncase \"${STUB_EXIT:-0}\" in 0|3|5) printf '%s' \"$STUB_CONTENT\" > \"$out\" ;; esac\nexit \"${STUB_EXIT:-0}\"\n");
    // systemctl stub: logs, fails while $D/fail exists.
    exe(
        "systemctl",
        "#!/bin/sh\n[ -e \"$D/fail\" ] && exit 1\necho \"$*\" >> \"$D/hup.log\"\n",
    );
    std::fs::write(d.join("root"), format!("{}\n", "a".repeat(64))).unwrap();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/pcr0-allow");
    let allow = d.join("allow.json");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let refresh = |content: &str, exit: &str| {
        Command::new("sh")
            .arg(dir.join("pcr0-allow-refresh.sh"))
            .env("PATH", &path)
            .env("CAPHUB", bin.join("caphub"))
            .env("RELEASELOG_MIRROR", d.join("m"))
            .env("RELEASELOG_SYNC", "")
            .env("TRUST_ROOT_FILE", d.join("root"))
            .env("BOX_CONFIG_FILE", d.join("box-config.json"))
            .env("ALLOW_FILE", &allow)
            .env("STUB_CONTENT", content)
            .env("STUB_EXIT", exit)
            .status()
            .unwrap()
            .code()
    };
    let signal = || {
        Command::new("sh")
            .arg(dir.join("pcr0-allow-signal.sh"))
            .env("PATH", &path)
            .env("D", &d)
            .env("ALLOW_FILE", &allow)
            .env("LEDGER_UNIT", "pb-ledger.service")
            .env("STATE", d.join("signalled"))
            .status()
            .unwrap()
            .code()
    };
    let hups = || {
        std::fs::read_to_string(d.join("hup.log"))
            .map(|s| s.lines().count())
            .unwrap_or(0)
    };
    assert_eq!(refresh("v1", "0"), Some(0));
    assert_eq!(signal(), Some(0));
    assert_eq!(hups(), 1);
    assert_eq!(signal(), Some(0), "unchanged: no signal");
    assert_eq!(hups(), 1);
    assert_eq!(refresh("v2", "3"), Some(3), "alarms: written, unit fails");
    assert_eq!(std::fs::read_to_string(&allow).unwrap(), "v2");
    std::fs::write(d.join("fail"), b"").unwrap();
    assert_ne!(signal(), Some(0), "signal failed");
    std::fs::remove_file(d.join("fail")).unwrap();
    assert_eq!(signal(), Some(0), "retried");
    assert_eq!(hups(), 2);
    // exit 5 (valid, only no-op junk alarms) is a success: written, signalled.
    assert_eq!(refresh("v5", "5"), Some(0));
    assert_eq!(std::fs::read_to_string(&allow).unwrap(), "v5");
    assert_eq!(signal(), Some(0));
    assert_eq!(hups(), 3);
    assert_eq!(refresh("v3", "1"), Some(1), "not verified");
    assert_eq!(std::fs::read_to_string(&allow).unwrap(), "v5", "untouched");
    // A link in place of the list is never followed.
    std::fs::remove_file(&allow).unwrap();
    std::os::unix::fs::symlink(d.join("root"), &allow).unwrap();
    assert_eq!(signal(), Some(2));
    assert_eq!(hups(), 3);
    // A bad trust root file.
    std::fs::write(d.join("root"), b"XYZ\n").unwrap();
    std::fs::remove_file(&allow).unwrap();
    assert_eq!(refresh("v4", "0"), Some(2));
}

#[test]
fn release_text_fields_are_plain() {
    use crate::kinds::{release, LogName, ReleaseInput};
    let root = Hash32::of(b"root");
    let ms = vec![manifest("box", &root)];
    let cfg = dev_cfg();
    let r = |component: &str, version: &str, build_record: Option<&str>| {
        release(&ReleaseInput {
            component,
            version,
            source_sha256: Hash32::of(b"src"),
            manifests: &ms,
            // a `box` image is measured (PCRs from its manifest).
            enclave_image: Some("box"),
            build_record: build_record.map(String::from),
            log: LogName::Dev,
            trust_root: &root,
            box_config: &cfg,
            previous_mode_a: None,
            box_main: Some(box_main()),
        })
    };
    assert!(r("box", "1.2.3+rc.1", Some("https://example.test/build/1")).is_ok());
    for (c, v, b) in [
        ("box\u{202e}", "1", None),
        ("box", "1 2", None),
        ("", "1", None),
        ("box", &"9".repeat(65), None),
        ("box", "1", Some("has space")),
        ("box", "1", Some("")),
    ] {
        assert!(r(c, v, b).is_err(), "{c:?} {v:?} {b:?}");
    }
}

#[test]
fn store_locations_fail_closed() {
    // security review (caphub-s3) note 1: a mistyped location never becomes an empty store.
    let d = tmp("store-loc");
    let root = Hash32::of(b"x").0;
    let try_store = |store: &str, extra: &[&str]| {
        let mut a: Vec<String> = [
            "draft",
            "--out",
            &d.join("o.json").display().to_string(),
            "--store",
            store,
            "--trust-root",
            &root,
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        a.extend(extra.iter().map(|x| x.to_string()));
        a.extend(["on", "--scope", "all"].iter().map(|x| x.to_string()));
        sign_owned(a)
    };
    let missing = d.join("nope").display().to_string();
    for store in [
        "S3://bucket",
        "s3:/bucket",
        "s3:bucket",
        "https://bucket",
        missing.as_str(),
    ] {
        assert_eq!(
            try_store(store, &[]).unwrap_err().0,
            crate::cli::EXIT_ERROR,
            "{store}"
        );
    }
    assert!(!d.join("nope").exists(), "nothing created");
    // s3:// with a bad bucket, or a plain-http endpoint without the local flag.
    assert_eq!(
        try_store("s3://Bad_Bucket", &["--s3-region", "eu-central-1"])
            .unwrap_err()
            .0,
        crate::cli::EXIT_ERROR
    );
    assert_eq!(
        try_store(
            "s3://pb-release-log",
            &[
                "--s3-region",
                "eu-central-1",
                "--s3-endpoint",
                "http://127.0.0.1:1"
            ]
        )
        .unwrap_err()
        .0,
        crate::cli::EXIT_ERROR
    );
}

#[test]
fn out_of_range_drafts_are_refused_never_a_panic() {
    // cli-verify review: from contracts-v0.27 canonical JSON refuses integers beyond ±(2^53−1);
    // a draft carrying one must give an exit code, never abort.
    let t = Team::new();
    let d = tmp("big-seq");
    let (store, root) = genesis_log(&t, "big-seq-log");
    let view = LogView::read(&store, &root).unwrap();
    let mut e = draft::next(&view, kinds::server_revoke("s1").unwrap(), T0).unwrap();
    e.seq = (1u64 << 53) + 1;
    std::fs::write(d.join("big.json"), serde_json::to_vec(&e).unwrap()).unwrap();
    let a: Vec<String> = [
        "check",
        "--draft",
        &d.join("big.json").display().to_string(),
        "--store",
        &store.dir().display().to_string(),
        "--trust-root",
        &root.0,
    ]
    .iter()
    .map(|x| x.to_string())
    .collect();
    let r = std::panic::catch_unwind(|| sign_owned(a)).expect("no panic");
    let code = r.unwrap_err().0;
    assert!(
        code == crate::cli::EXIT_REFUSED || code == crate::cli::EXIT_ERROR,
        "{code}"
    );
}

// ---------------------------------------------------------------- v0.28 review regressions

fn same_view(a: &LogView, b: &LogView) {
    assert_eq!(a.valid(), b.valid());
    assert_eq!(a.next_key(), b.next_key());
    assert_eq!(a.has_objects(), b.has_objects());
    assert_eq!(format!("{:?}", a.alarms()), format!("{:?}", b.alarms()));
}

#[test]
fn read_on_gives_the_same_view_as_a_fresh_read() {
    // after a 412 the publisher reads on; the view must equal a full re-read.
    let t = Team::new();
    let (store, root) = genesis_log(&t, "read-on");
    store
        .add_delete_marker("entries/000000000002.json")
        .unwrap();
    let mut v = LogView::read(&store, &root).unwrap();
    // The end key gains another marker and junk; someone else lands a valid entry after it.
    store
        .add_delete_marker("entries/000000000002.json")
        .unwrap();
    store
        .put_if_absent("entries/000000000002.json", b"junk")
        .unwrap();
    let mut theirs = draft::next(&v, kinds::server_revoke("s1").unwrap(), T0).unwrap();
    t.sign(&mut theirs, &["engineer-1"]);
    store
        .put_if_absent("entries/000000000003.json", &draft::bytes(&theirs).unwrap())
        .unwrap();
    v.read_on(&store).unwrap();
    let fresh = LogView::read(&store, &root).unwrap();
    same_view(&v, &fresh);
    // And they dry-run a candidate alike.
    let mut e = draft::next(&fresh, kinds::server_revoke("s2").unwrap(), T0).unwrap();
    t.sign(&mut e, &["engineer-2"]);
    let b = draft::bytes(&e).unwrap();
    assert_eq!(v.dry_run(&b, T0).is_ok(), fresh.dry_run(&b, T0).is_ok());
    // Reading on with nothing new changes nothing.
    v.read_on(&store).unwrap();
    same_view(&v, &fresh);
}

/// Answers 412 without anything appearing (or, with `ours`, after writing our own bytes: an
/// earlier attempt whose answer was lost).
struct Odd<'a> {
    inner: &'a LocalStore,
    write_ours: bool,
}
impl ObjectStore for Odd<'_> {
    fn entry(&self, key: &str) -> Result<pb_releaselog::StoredEntry, StoreError> {
        self.inner.entry(key)
    }
    fn put_if_absent(&self, key: &str, bytes: &[u8]) -> Result<Put, StoreError> {
        if self.write_ours {
            self.inner.put_if_absent(key, bytes)?;
        }
        Ok(Put::Exists)
    }
}

#[test]
fn a_412_with_nothing_there_is_inconsistent_and_our_own_landed_copy_counts() {
    let t = Team::new();
    let (store, root) = genesis_log(&t, "odd-412");
    let v = LogView::read(&store, &root).unwrap();
    let mut e = draft::next(&v, kinds::server_revoke("s1").unwrap(), T0).unwrap();
    t.sign(&mut e, &["engineer-1"]);
    assert!(matches!(
        publish(
            &Odd {
                inner: &store,
                write_ours: false
            },
            &root,
            &e
        ),
        Err(PublishError::Inconsistent { .. })
    ));
    let Published::Landed { seq, key, .. } = publish(
        &Odd {
            inner: &store,
            write_ours: true,
        },
        &root,
        &e,
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!(
        (seq, key.as_str()),
        (2, "entries/000000000002.json"),
        "a lost 200: our bytes are there"
    );
}

#[test]
fn a_too_early_refusal_tells_signers_what_to_do_if_they_abandon_it() {
    // at the command line.
    let t = Team::new();
    let d = tmp("too-early");
    let (store, root) = genesis_log(&t, "too-early-log");
    let v = LogView::read(&store, &root).unwrap();
    let mut r = draft::next(&v, release_body(), T0).unwrap();
    t.sign(&mut r, &["engineer-1", "engineer-2"]);
    publish(&store, &root, &r).unwrap();
    let v = LogView::read(&store, &root).unwrap();
    let mut sp = draft::next(
        &v,
        kinds::staging_passed_body(&v, 2, b"report").unwrap(),
        T0,
    )
    .unwrap();
    t.sign(&mut sp, &["staging-runner"]);
    publish(&store, &root, &sp).unwrap();
    let v = LogView::read(&store, &root).unwrap();
    let mut a = draft::next(&v, kinds::activation(&v, 2, false, None).unwrap(), T0).unwrap();
    t.sign(&mut a, &["manager-1", "manager-2"]);
    draft::write(&d.join("a.json"), &a).unwrap();
    let args: Vec<String> = [
        "publish",
        "--draft",
        &d.join("a.json").display().to_string(),
        "--resign-out",
        &d.join("r.json").display().to_string(),
        "--store",
        &store.dir().display().to_string(),
        "--trust-root",
        &root.0,
    ]
    .iter()
    .map(|x| x.to_string())
    .collect();
    let (code, msg) = sign_owned(args).unwrap_err();
    assert_eq!(code, crate::cli::EXIT_REFUSED);
    assert!(msg.contains("ABANDON") && msg.contains("seq 4"), "{msg}");
}

#[test]
fn read_on_keeps_an_unchanged_delete_marker_alarm() {
    // QA NF1: pb-releaselog raises a marker alarm once per key and count; reading the end key
    // again must not lose it.
    let t = Team::new();
    let (store, root) = genesis_log(&t, "read-on-marker");
    store
        .add_delete_marker("entries/000000000002.json")
        .unwrap();
    // Nothing new.
    let mut v = LogView::read(&store, &root).unwrap();
    v.read_on(&store).unwrap();
    same_view(&v, &LogView::read(&store, &root).unwrap());
    assert_eq!(v.alarms().len(), 1);
    // An entry then lands at that key (the Put::Created path of publish).
    let mut e = draft::next(&v, kinds::server_revoke("s1").unwrap(), T0).unwrap();
    t.sign(&mut e, &["engineer-1"]);
    store
        .put_if_absent("entries/000000000002.json", &draft::bytes(&e).unwrap())
        .unwrap();
    v.read_on(&store).unwrap();
    same_view(&v, &LogView::read(&store, &root).unwrap());
}

#[test]
fn a_shared_key_signs_as_its_manager_id_with_as() {
    // one key may be one engineer id and one manager id. A signature counts for the
    // role of its signer id, so the shape "two personal keys, each engineer-n + manager-n"
    // needs `sign add --key K --as manager-n`. --as is refused for a member not holding the key.
    let d = tmp("sign-as");
    let k1 = keys::keygen("engineer-1", &d.join("k1.key"), &d.join("k1.bak")).unwrap();
    let k2 = keys::keygen("engineer-2", &d.join("k2.key"), &d.join("k2.bak")).unwrap();
    let m = |id: &str, role: Role, k: &SoftwareKey| KeySetMember {
        id: id.into(),
        role,
        alg: SigAlg::MlDsa65,
        public_key: B64u::encode(k.public_key()),
    };
    let members = vec![
        m("engineer-1", Role::Engineer, &k1),
        m("manager-1", Role::Manager, &k1),
        m("engineer-2", Role::Engineer, &k2),
        m("manager-2", Role::Manager, &k2),
        m(
            "staging-runner",
            Role::StagingRunner,
            &key("staging-runner"),
        ),
        m("watcher-off", Role::WatcherOff, &key("watcher-off")),
    ];
    let args = |file: &str, as_id: Option<&str>| crate::cli::KeyArgs {
        key: Some(d.join(file)),
        as_id: as_id.map(String::from),
        external: None,
        external_args: vec![],
        id: None,
        external_timeout_secs: 300,
    };
    let mut g = genesis::draft(members.clone(), T0).unwrap();
    // Without --as, K1 signs as engineer-1: not a manager signature.
    let s = crate::cli::signer(&args("k1.key", None), &members).unwrap();
    assert_eq!(s.id(), "engineer-1");
    for (file, id) in [("k1.key", "manager-1"), ("k2.key", "manager-2")] {
        let s = crate::cli::signer(&args(file, Some(id)), &members).unwrap();
        assert_eq!(s.id(), id);
        draft::add_signature(&mut g, s.as_ref(), &members).unwrap();
    }
    genesis::check(&g).unwrap();
    // Never a way to sign as a member holding another key.
    for bad in ["engineer-2", "manager-2", "staging-runner", "nobody"] {
        assert!(
            crate::cli::signer(&args("k1.key", Some(bad)), &members).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn sign_add_refuses_ambiguous_signer_flags() {
    // QA of 93068f1: `--key K --id manager-1` used to sign silently as K's own id; --as needs --key
    // and never goes with --external. All are refused by the parser, before anything is read.
    let base = [
        "add",
        "--draft",
        "/nonexistent/d.json",
        "--expect-signing-sha256",
        "00",
    ];
    for extra in [
        &["--key", "/nonexistent/k.key", "--id", "manager-1"][..],
        &["--as", "manager-1"][..],
        &[
            "--as",
            "manager-1",
            "--external",
            "/bin/true",
            "--id",
            "manager-1",
        ][..],
        &["--id", "manager-1"][..],
    ] {
        let args: Vec<&str> = base.iter().chain(extra).copied().collect();
        assert_eq!(sign(&args).map_err(|(c, _)| c), Err(99), "{extra:?}");
    }
    // The accepted forms still parse (they then fail on the missing draft, not in the parser).
    for extra in [
        &["--key", "/nonexistent/k.key"][..],
        &["--key", "/nonexistent/k.key", "--as", "manager-1"][..],
        &["--external", "/bin/true", "--id", "manager-1"][..],
    ] {
        let args: Vec<&str> = base.iter().chain(extra).copied().collect();
        assert_ne!(sign(&args).map_err(|(c, _)| c), Err(99), "{extra:?}");
    }
}

// ---------------------------------------------------------------- v0.29 release files

#[test]
fn box_config_is_checked_and_written_canonical() {
    use crate::kinds::LogName::{Dev, Prod};
    use crate::relfiles::{read_box_config, write_box_config};
    let one = write_box_config(&cfg_draft("dev", &[ARN1]), Dev, None).unwrap();
    assert!(
        !one.ends_with(b"\n") && !one.contains(&b'\n') && !one.starts_with(b"{\n"),
        "canonical, no newline"
    );
    assert_eq!(read_box_config(&one, Dev).unwrap(), vec![ARN1.to_string()]);
    assert!(read_box_config(&one, Prod).is_err(), "names the dev log");
    assert!(
        read_box_config(&cfg_draft("dev", &[ARN1]), Dev).is_err(),
        "a hand-written (pretty) file is refused"
    );
    // appended only, oldest first.
    let two = write_box_config(&cfg_draft("dev", &[ARN1, ARN2]), Dev, Some(&one)).unwrap();
    for (arns, why) in [
        (vec![ARN2], "a key removed"),
        (vec![ARN2, ARN1], "reordered"),
        (vec![], "empty"),
        (vec![ARN1, ARN1], "duplicate"),
        (vec!["alias/rulebook"], "an alias"),
        (
            vec!["arn:aws:kms:eu-central-1:111122223333:key/ABCD"],
            "uppercase id",
        ),
    ] {
        assert!(
            write_box_config(&cfg_draft("dev", &arns), Dev, Some(&two)).is_err(),
            "{why}"
        );
    }
    // prod is COMPLIANCE for at least 10 years.
    assert!(write_box_config(&cfg_draft("prod", &[ARN1]), Prod, None).is_ok());
    let edit = |log: &str, f: &dyn Fn(&mut serde_json::Value)| {
        let mut v: serde_json::Value = serde_json::from_slice(&cfg_draft(log, &[ARN1])).unwrap();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    };
    let lock = |m: &'static str, d: Option<u64>, y: Option<u64>| {
        move |v: &mut serde_json::Value| {
            v["aws"]["signing_bucket_lock"] = serde_json::json!({"mode": m, "days": d, "years": y})
        }
    };
    for (f, why) in [
        (
            edit("prod", &lock("GOVERNANCE", None, Some(10))),
            "prod GOVERNANCE",
        ),
        (edit("prod", &lock("COMPLIANCE", None, Some(9))), "9 years"),
        (
            edit("prod", &lock("COMPLIANCE", Some(3649), None)),
            "3649 days",
        ),
        (
            edit("prod", &lock("COMPLIANCE", Some(3653), Some(10))),
            "both",
        ),
        (
            edit("prod", &|v| v["aws"] = serde_json::json!({})),
            "no lock",
        ),
        (edit("prod", &|v| v["log"] = "dev".into()), "names dev"),
        (
            edit("prod", &|v| {
                v.as_object_mut().unwrap().remove("log");
            }),
            "no log",
        ),
        (
            edit("prod", &|v| v["aws"]["secret_access_key"] = "x".into()),
            "a secret",
        ),
        (
            edit("prod", &|v| {
                v["aws"]["passphrase_key_arn"] = "hunter2".into()
            }),
            "an _arn field that holds no ARN",
        ),
        (
            edit("prod", &|v| v["aws"]["token"] = "arn:aws:kms:x".into()),
            "only _arn names are exempt",
        ),
        (
            edit("prod", &|v| {
                v["openbao_ca_pem"] = "-----BEGIN PRIVATE KEY-----".into()
            }),
            "a private key",
        ),
        (
            edit("prod", &|v| v["limits"] = serde_json::json!(1.5)),
            "a float",
        ),
    ] {
        assert!(write_box_config(&f, Prod, None).is_err(), "{why}");
    }
    // An ARN in a *_arn field names a key; it is no secret (the passphrase KMS key, box-transport 3b-2).
    assert!(write_box_config(
        &edit("prod", &|v| {
            v["aws"]["passphrase_key_arn"] =
                "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-0000000000b1"
                    .into()
        }),
        Prod,
        None
    )
    .is_ok());
    assert!(write_box_config(
        &edit("prod", &lock("COMPLIANCE", Some(3653), None)),
        Prod,
        None
    )
    .is_ok());
    // on the `dev` log, COMPLIANCE needs at least 365 days (it was 10 years on every log); GOVERNANCE has no minimum.
    assert!(write_box_config(&edit("dev", &lock("COMPLIANCE", Some(1), None)), Dev, None).is_err());
    assert!(write_box_config(
        &edit("dev", &lock("COMPLIANCE", Some(364), None)),
        Dev,
        None
    )
    .is_err());
    assert!(write_box_config(&edit("dev", &lock("COMPLIANCE", None, Some(9))), Dev, None).is_ok());
    assert!(write_box_config(&edit("dev", &lock("COMPLIANCE", None, Some(10))), Dev, None).is_ok());
    assert!(write_box_config(&edit("dev", &lock("GOVERNANCE", Some(1), None)), Dev, None).is_ok());
    // days/years are u32 in box-main.
    let big = u64::from(u32::MAX) + 1;
    assert!(write_box_config(
        &edit("dev", &lock("GOVERNANCE", Some(big), None)),
        Dev,
        None
    )
    .is_err());
    assert!(write_box_config(
        &edit("prod", &lock("COMPLIANCE", None, Some(big))),
        Prod,
        None
    )
    .is_err());
    assert!(write_box_config(
        &edit("prod", &lock("COMPLIANCE", None, Some(u64::from(u32::MAX)))),
        Prod,
        None
    )
    .is_ok());
}

#[test]
fn release_manifests_must_match_the_committed_box_config() {
    use crate::kinds::{release, LogName, ReleaseInput};
    let root = Hash32::of(b"root");
    let ms = vec![manifest("box", &root), manifest("door", &root)];
    let cfg = dev_cfg();
    let r = |ms: &[pb_formats::releaselog::BuildManifest], cfg: &[u8], prev: Option<&[String]>| {
        release(&ReleaseInput {
            component: "box",
            version: "0.2.0",
            source_sha256: Hash32::of(b"src"),
            manifests: ms,
            enclave_image: Some("box"),
            build_record: None,
            log: LogName::Dev,
            trust_root: &root,
            box_config: cfg,
            previous_mode_a: prev,
            box_main: Some(box_main()),
        })
    };
    assert!(r(&ms, &cfg, None).is_ok());
    assert!(
        r(&ms, &cfg, Some(&[ARN1.to_string()])).is_ok(),
        "the same list extends itself"
    );
    assert!(
        r(&ms, &cfg, Some(&[ARN2.to_string()])).is_err(),
        "the last activated list is not a prefix"
    );
    assert!(
        r(&ms, &cfg, Some(&[ARN1.to_string(), ARN2.to_string()])).is_err(),
        "a key dropped since the last activation"
    );
    let mut other = ms.clone();
    other[1].box_config_sha256 = Hash32::of(b"another config");
    assert!(r(&other, &cfg, None).is_err(), "built from another config");
    let mut arns = ms.clone();
    arns[0].rulebook_mode_a_kms_arns.push(ARN2.into());
    assert!(
        r(&arns, &cfg, None).is_err(),
        "list differs from the config"
    );
    let mut pretty = cfg_draft("dev", &[ARN1]);
    let mut same_hash = ms.clone();
    for m in &mut same_hash {
        m.box_config_sha256 = Hash32::of(&pretty);
    }
    assert!(
        r(&same_hash, &pretty, None).is_err(),
        "a non-canonical committed file"
    );
    pretty.clear();
    assert!(r(&ms, &pretty, None).is_err(), "no config");
}

#[test]
fn the_previous_manifest_is_tied_to_the_last_activation() {
    use crate::kinds::*;
    use pb_formats::releaselog::ImageRef;
    let t = Team::new();
    let (store, root) = genesis_log(&t, "mode-a-prev");
    let m = manifest("box", &root);
    let view = LogView::read(&store, &root).unwrap();
    assert_eq!(
        previous_mode_a_list(&view, "box", None).unwrap(),
        None,
        "never activated"
    );
    assert!(
        previous_mode_a_list(&view, "box", Some(&m)).is_err(),
        "nothing to tie it to"
    );
    let mut body = release_body();
    if let EntryBody::Release { commit, images, .. } = &mut body {
        *commit = m.commit.clone();
        *images = vec![ImageRef {
            name: m.image.clone(),
            digest: m.docker_image_id.clone(),
            inputs_sha256: m.input_fingerprint.clone(),
        }];
    }
    let mut r = draft::next(&view, body, T0).unwrap();
    t.sign(&mut r, &["engineer-1", "engineer-2"]);
    publish(&store, &root, &r).unwrap();
    let view = LogView::read(&store, &root).unwrap();
    assert_eq!(
        previous_mode_a_list(&view, "box", None).unwrap(),
        None,
        "released but not activated"
    );
    let mut sp = draft::next(&view, staging_passed_body(&view, 2, b"report").unwrap(), T0).unwrap();
    t.sign(&mut sp, &["staging-runner"]);
    publish(&store, &root, &sp).unwrap();
    let view = LogView::read(&store, &root).unwrap();
    let mut a = draft::next(
        &view,
        activation(&view, 2, true, Some("CVE fix".into())).unwrap(),
        T0,
    )
    .unwrap();
    t.sign(
        &mut a,
        &["engineer-1", "engineer-2", "manager-1", "manager-2"],
    );
    assert!(matches!(
        publish(&store, &root, &a).unwrap(),
        Published::Landed { .. }
    ));
    let view = LogView::read(&store, &root).unwrap();
    assert!(
        previous_mode_a_list(&view, "box", None).is_err(),
        "the manifest is required"
    );
    assert_eq!(
        previous_mode_a_list(&view, "box", Some(&m)).unwrap(),
        Some(&[ARN1.to_string()][..])
    );
    assert_eq!(
        previous_mode_a_list(&view, "door", None).unwrap(),
        None,
        "per component"
    );
    for (f, why) in [
        (
            &(|m: &mut pb_formats::releaselog::BuildManifest| m.commit = "2".repeat(40))
                as &dyn Fn(&mut _),
            "commit",
        ),
        (
            &|m: &mut pb_formats::releaselog::BuildManifest| m.image = "door".into(),
            "right commit, wrong image",
        ),
        (
            &|m: &mut pb_formats::releaselog::BuildManifest| m.input_fingerprint = Hash32::of(b"x"),
            "inputs",
        ),
        (
            &|m: &mut pb_formats::releaselog::BuildManifest| {
                m.docker_image_id = format!("sha256:{}", "a".repeat(64))
            },
            "digest",
        ),
        (
            &|m: &mut pb_formats::releaselog::BuildManifest| m.rulebook_mode_a_kms_arns = vec![],
            "an empty list",
        ),
    ] {
        let mut x = m.clone();
        f(&mut x);
        assert!(
            previous_mode_a_list(&view, "box", Some(&x)).is_err(),
            "{why}"
        );
    }
}

#[test]
fn historic_certs_are_sorted_unique_and_per_log() {
    use crate::kinds::LogName::{Dev, Prod};
    use crate::relfiles::{cert_sha256, read_historic_certs, write_historic_certs};
    let der = |n: u8| {
        let mut d = vec![0x30, 0x82, 0x01, 0x00];
        d.extend(std::iter::repeat_n(n, 100));
        d
    };
    let (a, b) = (cert_sha256(&der(1)).unwrap(), cert_sha256(&der(2)).unwrap());
    assert!(
        cert_sha256(b"-----BEGIN CERTIFICATE-----\n").is_err(),
        "PEM"
    );
    assert!(cert_sha256(&[0x31; 100]).is_err(), "not a SEQUENCE");
    let one = write_historic_certs(Dev, None, std::slice::from_ref(&b)).unwrap();
    assert!(!one.ends_with(b"\n"));
    let two = write_historic_certs(Dev, Some(&one), std::slice::from_ref(&a)).unwrap();
    let h = read_historic_certs(&two, Dev).unwrap();
    let mut want = vec![a.0.clone(), b.0.clone()];
    want.sort();
    assert_eq!(
        h.cert_sha256
            .iter()
            .map(|x| x.0.clone())
            .collect::<Vec<_>>(),
        want
    );
    assert_eq!(h.log, "dev");
    assert!(
        read_historic_certs(&two, Prod).is_err(),
        "another log's file"
    );
    assert!(
        write_historic_certs(Dev, Some(&two), std::slice::from_ref(&a)).is_err(),
        "already listed"
    );
    assert!(write_historic_certs(Dev, None, &[]).is_err(), "empty");
    assert!(
        write_historic_certs(Dev, None, &[Hash32(a.0.to_uppercase())]).is_err(),
        "uppercase hex"
    );
    let mut nl = two.clone();
    nl.push(b'\n');
    assert!(read_historic_certs(&nl, Dev).is_err(), "a trailing newline");
    let unsorted = format!(
        "{{\"cert_sha256\":[\"{}\",\"{}\"],\"log\":\"dev\",\"v\":1}}",
        want[1], want[0]
    );
    assert!(
        read_historic_certs(unsorted.as_bytes(), Dev).is_err(),
        "unsorted"
    );
}

#[test]
fn anchor_pins_rotate_by_appending_a_deployment() {
    use crate::pins::{anchor_pin, anchor_rotate, check_anchor_pin, Env};
    const A: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    const B: &str = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
    let p = anchor_pin(Env::Dev, A).unwrap();
    assert_eq!(p.deployments.len(), 1);
    assert_eq!(p.deployments[0].from_epoch, 1);
    let r = anchor_rotate(Env::Dev, &p, 500, B).unwrap();
    assert_eq!(r.deployments[1].from_epoch, 500);
    assert!(check_anchor_pin(Env::Dev, &r).is_ok());
    assert!(check_anchor_pin(Env::Prod, &r).is_err(), "another env");
    assert!(
        anchor_rotate(Env::Dev, &r, 500, A).is_err(),
        "not increasing"
    );
    assert!(
        anchor_rotate(Env::Dev, &r, 900, A).is_err(),
        "a contract twice"
    );
    assert!(
        anchor_rotate(Env::Dev, &p, 1, B).is_err(),
        "epoch 1 is taken"
    );
    assert!(
        anchor_rotate(
            Env::Dev,
            &r,
            500,
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"
        )
        .is_err(),
        "a new contract from the last deployment's own epoch"
    );
    assert!(anchor_rotate(
        Env::Dev,
        &r,
        501,
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"
    )
    .is_ok());
    assert!(
        anchor_rotate(Env::Dev, &p, 9, &B.to_ascii_lowercase()).is_err(),
        "not checksummed"
    );
    let mut late = p.clone();
    late.deployments[0].from_epoch = 2;
    assert!(
        check_anchor_pin(Env::Dev, &late).is_err(),
        "the first starts at epoch 1"
    );
    let mut none = p.clone();
    none.deployments.clear();
    assert!(check_anchor_pin(Env::Dev, &none).is_err());
    // chain_id is per deployment; every deployment is checked, not only the first.
    assert!(r.deployments.iter().all(|d| d.chain_id == 80002));
    let mut other_chain = r.clone();
    other_chain.deployments[1].chain_id = 137;
    assert!(
        check_anchor_pin(Env::Dev, &other_chain).is_err(),
        "a deployment on another chain"
    );
}

#[test]
fn cli_writes_the_v029_release_files() {
    let d = tmp("v029-files");
    let p = |n: &str| d.join(n).display().to_string();
    std::fs::create_dir_all(d.join("next")).unwrap();
    std::fs::write(d.join("draft1.json"), cfg_draft("dev", &[ARN1])).unwrap();
    std::fs::write(d.join("draft2.json"), cfg_draft("dev", &[ARN2])).unwrap();
    let cfg = |draft: &str, prev: Option<&str>, out: &str| {
        let mut a = vec![
            "pin".to_string(),
            "box-config".into(),
            "--log".into(),
            "dev".into(),
            // The config is checked under the log's TRUST ROOT (cfg_draft names Hash32::of(b"root")).
            "--trust-root".into(),
            Hash32::of(b"root").0,
        ];
        a.extend(["--draft".into(), p(draft), "--out".into(), p(out)]);
        if let Some(x) = prev {
            a.extend(["--previous".into(), p(x)]);
        }
        sign_owned(a)
    };
    cfg("draft1.json", None, "box-config.dev.json").unwrap();
    assert_eq!(
        std::fs::read(d.join("box-config.dev.json")).unwrap(),
        dev_cfg()
    );
    assert!(
        cfg("draft1.json", None, "box-config.dev.json").is_err(),
        "never overwrites"
    );
    assert!(
        cfg("draft1.json", None, "next/box-config.prod.json").is_err(),
        "file name"
    );
    let (code, msg) = cfg(
        "draft2.json",
        Some("box-config.dev.json"),
        "next/box-config.dev.json",
    )
    .unwrap_err();
    assert_eq!(code, crate::cli::EXIT_REFUSED);
    assert!(msg.contains("does not extend"), "{msg}");

    let mut der = vec![0x30, 0x82, 0x01, 0x00];
    der.extend([7u8; 100]);
    std::fs::write(d.join("c.der"), &der).unwrap();
    let extra = "e".repeat(64);
    sign(&[
        "pin",
        "historic-certs",
        "--log",
        "dev",
        "--cert",
        &p("c.der"),
        "--cert-sha256",
        &extra,
        "--out",
        &p("historic-certs.dev.json"),
    ])
    .unwrap();
    let h = crate::relfiles::read_historic_certs(
        &std::fs::read(d.join("historic-certs.dev.json")).unwrap(),
        crate::kinds::LogName::Dev,
    )
    .unwrap();
    assert_eq!(h.cert_sha256.len(), 2);

    const A: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    const B: &str = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
    let anchor = p("ledger-anchor.dev.json");
    sign(&[
        "pin",
        "anchor",
        "--env",
        "dev",
        "--contract",
        A,
        "--out",
        &anchor,
    ])
    .unwrap();
    assert!(
        sign(&[
            "pin",
            "anchor",
            "--env",
            "dev",
            "--contract",
            B,
            "--from-epoch",
            "7",
            "--out",
            &p("next/ledger-anchor.dev.json")
        ])
        .is_err(),
        "--from-epoch needs --previous"
    );
    sign(&[
        "pin",
        "anchor",
        "--env",
        "dev",
        "--contract",
        B,
        "--previous",
        &anchor,
        "--from-epoch",
        "7",
        "--out",
        &p("next/ledger-anchor.dev.json"),
    ])
    .unwrap();
    let r: pb_formats::ledger::LedgerAnchorPin =
        serde_json::from_slice(&std::fs::read(d.join("next/ledger-anchor.dev.json")).unwrap())
            .unwrap();
    assert_eq!(r.deployments.len(), 2);
}

#[test]
fn root_key_pins_rotate_by_appending_a_key() {
    // first key from epoch 1, from_epoch strictly increasing, no key twice.
    use crate::pins::{check_root_key_pin, root_key_pin, root_key_rotate, Env};
    let arn = "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-0000-0000-000000000000";
    let (k1, k2) = (
        key("root 1").public_key().to_vec(),
        key("root 2").public_key().to_vec(),
    );
    let p = root_key_pin(Env::Dev, &k1, arn).unwrap();
    assert!(check_root_key_pin(Env::Dev, &p).is_ok());
    assert!(check_root_key_pin(Env::Prod, &p).is_err(), "another env");
    let r = root_key_rotate(Env::Dev, &p, 100, &k2, arn).unwrap();
    assert_eq!(r.keys.len(), 2);
    assert_eq!((r.keys[0].from_epoch, r.keys[1].from_epoch), (1, 100));
    assert!(
        root_key_rotate(Env::Dev, &p, 1, &k2, arn).is_err(),
        "epoch 1 is taken"
    );
    assert!(
        root_key_rotate(Env::Dev, &r, 200, &k1, arn).is_err(),
        "a key twice"
    );
    assert!(
        root_key_rotate(Env::Dev, &r, 50, key("root 3").public_key(), arn).is_err(),
        "not increasing"
    );
    let mut late = p.clone();
    late.keys[0].from_epoch = 2;
    assert!(check_root_key_pin(Env::Dev, &late).is_err());
    let mut forged = r.clone();
    forged.keys[1].root_key_id = forged.keys[0].root_key_id.clone();
    assert!(
        check_root_key_pin(Env::Dev, &forged).is_err(),
        "id must be the key's hash"
    );
}

/// with the real values: trust root f1402fc9…59b9 → its committed file hashes to 2e2c65f3…c367,
/// the value ci-repro's EIF manifest (signing-box 1324f2a) carries. The root value itself is refused.
#[test]
fn manifest_trust_root_is_the_sha256_of_the_trust_root_file() {
    let root = Hash32("f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9".into());
    assert_eq!(
        crate::kinds::trust_root_file_sha256(&root).0,
        "2e2c65f333e561517c5fbb9361c72c2e3f3bad71d8dfdcc8ffde560fb5d0c367"
    );
    let m = manifest("box", &root);
    assert_eq!(
        m.trust_root_sha256.0,
        "2e2c65f333e561517c5fbb9361c72c2e3f3bad71d8dfdcc8ffde560fb5d0c367"
    );
}

/// The writer refuses what box-main refuses. Prod COMPLIANCE needs 3653 days or 10
/// years (3650 days is short of 10 calendar years); the `dev` log (staging continues it) 365 days or 1 year. Days and
/// years are compared as given.
#[test]
fn formats_71_118_writer_compliance_length_depends_on_the_log() {
    use crate::kinds::LogName::{self, Dev, Prod};
    use crate::relfiles::write_box_config;
    let ok = |log: LogName, k: &str, n: u64| {
        let name = if log == Prod { "prod" } else { "dev" };
        let mut v: serde_json::Value = serde_json::from_slice(&cfg_draft(name, &[ARN1])).unwrap();
        v["aws"]["signing_bucket_lock"] = serde_json::json!({ "mode": "COMPLIANCE", k: n });
        write_box_config(&serde_json::to_vec(&v).unwrap(), log, None).is_ok()
    };
    for (log, k, n, want) in [
        (Prod, "days", 3650, false),
        (Prod, "days", 3652, false),
        (Prod, "days", 3653, true),
        (Prod, "years", 10, true),
        (Prod, "years", 9, false),
        (Prod, "days", 365, false),
        (Dev, "days", 364, false),
        (Dev, "days", 365, true),
        (Dev, "years", 1, true),
    ] {
        assert_eq!(ok(log, k, n), want, "{log:?} {k} {n}");
    }
}

// ---- the release command calls pb-releaselog's dev gate ----

fn dev_team() -> Team {
    let mut t = Team::new();
    t.keys.push((key("dev-runner"), Role::DevRunner));
    t
}

fn img(name: &str, d: &str) -> pb_formats::releaselog::ImageRef {
    pb_formats::releaselog::ImageRef {
        name: name.into(),
        digest: format!("sha256:{}", Hash32::of(d.as_bytes()).0),
        inputs_sha256: Hash32::of(format!("in-{d}").as_bytes()),
    }
}

fn counts(
    passed: u64,
    failed: u64,
    skipped: u64,
    not_run: u64,
) -> pb_formats::releaselog::TestCounts {
    pb_formats::releaselog::TestCounts {
        passed,
        failed,
        skipped,
        not_run,
    }
}

fn dev_passed(
    src: &[u8],
    images: Vec<pb_formats::releaselog::ImageRef>,
    c: pb_formats::releaselog::TestCounts,
) -> EntryBody {
    EntryBody::DevPassed {
        source_sha256: Hash32::of(src),
        images,
        box_standin_fingerprint: Some("sha256:standin".into()),
        standin_images: Some(vec![pb_formats::releaselog::StandinImage {
            name: "box".into(),
            digest: "sha256:standin".into(),
        }]),
        box_main: None,
        dev_log_id: Hash32::of(b"dev log"),
        suite_sha256: Hash32::of(b"suite"),
        counts: c,
    }
}

/// A dev_passed for releases that sign box_config_sha256: no stand-in fields, ALL images, and box_main for the box.
fn dev_passed_v2(
    src: &[u8],
    images: Vec<pb_formats::releaselog::ImageRef>,
    c: pb_formats::releaselog::TestCounts,
) -> EntryBody {
    match dev_passed(src, images, c) {
        EntryBody::DevPassed {
            source_sha256,
            images,
            dev_log_id,
            suite_sha256,
            counts,
            ..
        } => EntryBody::DevPassed {
            source_sha256,
            images,
            box_standin_fingerprint: None,
            standin_images: None,
            box_main: Some(box_main()),
            dev_log_id,
            suite_sha256,
            counts,
        },
        _ => unreachable!(),
    }
}

fn rel(
    src: &[u8],
    images: Vec<pb_formats::releaselog::ImageRef>,
    pcrs_: Option<Pcrs>,
) -> EntryBody {
    // a box release (PCRs or a `box` image, pb-releaselog's definition) past ceiling 0
    // names its config and box-main; `rel_bare` keeps the pre-#4 shape for the permanent negative.
    let is_box = pcrs_.is_some()
        || images
            .iter()
            .any(|i| i.name == pb_releaselog::BOX_IMAGE_NAME);
    match rel_bare(src, images, pcrs_) {
        EntryBody::Release {
            component,
            version,
            commit,
            source_sha256,
            images,
            pcrs,
            build_record,
            ..
        } => EntryBody::Release {
            component,
            version,
            commit,
            source_sha256,
            images,
            pcrs,
            build_record,
            box_config_sha256: is_box.then(|| Hash32::of(b"box config")),
            box_main: is_box.then(box_main),
        },
        _ => unreachable!(),
    }
}

/// A release without box_config_sha256/box_main (the shape before the box-fields ceiling).
fn rel_bare(
    src: &[u8],
    images: Vec<pb_formats::releaselog::ImageRef>,
    pcrs_: Option<Pcrs>,
) -> EntryBody {
    EntryBody::Release {
        component: "pb".into(),
        version: "2.3.0".into(),
        commit: "0".repeat(40),
        source_sha256: Hash32::of(src),
        images,
        pcrs: pcrs_,
        build_record: None,
        box_config_sha256: None,
        box_main: None,
    }
}

/// Appends `body` signed by `ids`; Ok(seq) if readers apply it, Err otherwise.
fn append(
    t: &Team,
    store: &LocalStore,
    root: &Hash32,
    body: EntryBody,
    ids: &[&str],
) -> Result<u64, PublishError> {
    let view = LogView::read(store, root).unwrap();
    let mut e = draft::next(&view, body, T0).unwrap();
    t.sign(&mut e, ids);
    match publish(store, root, &e)? {
        Published::Landed { seq, .. } => Ok(seq),
        other => panic!("unexpected {other:?}"),
    }
}

fn gate(store: &LocalStore, root: &Hash32, body: &EntryBody) -> Result<(), String> {
    let r = LogView::read(store, root).unwrap().report().unwrap();
    kinds::admission(&r, body).map_err(|e| e.to_string())
}

#[test]
fn formats_71_161_run_staging_needs_an_admitting_dev_passed() {
    let t = dev_team();
    let (store, root) = genesis_log(&t, "dev-gate");
    let eng = ["engineer-1", "engineer-2"];
    let svc = append(
        &t,
        &store,
        &root,
        rel(b"src", vec![img("api", "a1")], None),
        &eng,
    )
    .unwrap();
    let boxed = append(
        &t,
        &store,
        &root,
        rel(
            b"src",
            vec![img("box", "b1"), img("api", "a1")],
            Some(pcrs()),
        ),
        &eng,
    )
    .unwrap();
    // A measured release without a `box` image: readers keep it (no retroactive rule), the gate refuses it.
    let unboxed = append(
        &t,
        &store,
        &root,
        rel(b"src", vec![img("api", "a1")], Some(pcrs())),
        &eng,
    )
    .unwrap();
    let run = |s: u64| EntryBody::RunStaging { release_seq: s };
    let refused_with = |b: &EntryBody, m: &str| {
        let e = gate(&store, &root, b).expect_err(m);
        assert!(e.contains("run_staging refused") && e.contains(m), "{e}");
    };
    refused_with(&run(99), "not a valid release");
    refused_with(&run(svc), "no dev_passed");
    refused_with(&run(unboxed), "stand-in images malformed");

    // dev_passed entries that readers refuse never admit anything: wrong signer, any non-zero
    // failed/skipped/not_run, nothing passed.
    let ok_imgs = || vec![img("api", "a1")];
    assert!(
        append(
            &t,
            &store,
            &root,
            dev_passed(b"src", ok_imgs(), counts(9, 0, 0, 0)),
            &["staging-runner"]
        )
        .is_err(),
        "non-Kd signer"
    );
    assert!(
        append(
            &t,
            &store,
            &root,
            dev_passed(b"src", ok_imgs(), counts(9, 0, 0, 0)),
            &["engineer-1"]
        )
        .is_err(),
        "non-Kd signer"
    );
    for c in [
        counts(9, 1, 0, 0),
        counts(9, 0, 1, 0),
        counts(9, 0, 0, 1),
        counts(0, 0, 0, 0),
    ] {
        assert!(
            append(
                &t,
                &store,
                &root,
                dev_passed(b"src", ok_imgs(), c.clone()),
                &["dev-runner"]
            )
            .is_err(),
            "{c:?}"
        );
    }
    refused_with(&run(svc), "no dev_passed");

    // Source mismatch, image mismatch.
    append(
        &t,
        &store,
        &root,
        dev_passed(b"other", ok_imgs(), counts(9, 0, 0, 0)),
        &["dev-runner"],
    )
    .unwrap();
    refused_with(&run(svc), "no dev_passed");
    append(
        &t,
        &store,
        &root,
        dev_passed(b"src", vec![img("api", "a2")], counts(9, 0, 0, 0)),
        &["dev-runner"],
    )
    .unwrap();
    refused_with(&run(svc), "tested other images");

    // A matching one admits both: the box image is left out of the comparison.
    let dev = append(
        &t,
        &store,
        &root,
        dev_passed(b"src", ok_imgs(), counts(9, 0, 0, 0)),
        &["dev-runner"],
    )
    .unwrap();
    assert_eq!(gate(&store, &root, &run(svc)), Ok(()));
    // PERMANENT NEGATIVE (signing-box #4): an earlier (stand-in) dev_passed no
    // longer admits a box release that carries box_main; only a dev_passed for releases that sign box_config_sha256, whose box_main
    // matches does (every non-box image digest-exact, the box by box-main).
    refused_with(&run(boxed), "tested other images");
    append(
        &t,
        &store,
        &root,
        dev_passed_v2(
            b"src",
            vec![img("box", "b2"), img("api", "a1")],
            counts(9, 0, 0, 0),
        ),
        &["dev-runner"],
    )
    .unwrap();
    assert_eq!(gate(&store, &root, &run(boxed)), Ok(()));
    let rep = LogView::read(&store, &root).unwrap().report().unwrap();
    assert_eq!(rep.dev_gate(svc), Ok(dev));

    // Off switches after dev_passed: a tenant scope blocks nothing, BoxVersion blocks that box
    // release only, All blocks everything.
    let off = |scope| EntryBody::OffSwitch {
        scope,
        reason_code: "drill".into(),
    };
    append(
        &t,
        &store,
        &root,
        off(SwitchScope::Tenant {
            tenant: Hash32::of(b"t-1"),
        }),
        &["watcher-off"],
    )
    .unwrap();
    assert_eq!(gate(&store, &root, &run(svc)), Ok(()));
    append(
        &t,
        &store,
        &root,
        off(SwitchScope::BoxVersion { pcr0: pcrs().pcr0 }),
        &["watcher-off"],
    )
    .unwrap();
    refused_with(&run(boxed), "off switch");
    assert_eq!(gate(&store, &root, &run(svc)), Ok(()));
    append(&t, &store, &root, off(SwitchScope::All), &["watcher-off"]).unwrap();
    refused_with(&run(svc), "off switch");
}

// The log decides, for the release command too. A log that never registered Kd
// (prod, or staging before Kd) is not gated: run_staging needs no dev_passed, exactly as the
// installer. The box-image rule still applies there. A log with Kd is gated (above).
#[test]
fn formats_71_169_a_log_without_kd_is_not_gated() {
    let t = Team::new();
    let (store, root) = genesis_log(&t, "no-kd");
    let rep = LogView::read(&store, &root).unwrap().report().unwrap();
    assert_eq!(rep.dev_runner_since, None);
    let eng = ["engineer-1", "engineer-2"];
    let svc = append(
        &t,
        &store,
        &root,
        rel(b"src", vec![img("api", "a1")], None),
        &eng,
    )
    .unwrap();
    assert_eq!(
        gate(&store, &root, &EntryBody::RunStaging { release_seq: svc }),
        Ok(())
    );
    let e = gate(
        &store,
        &root,
        &rel(b"src", vec![img("api", "a1")], Some(pcrs())),
    )
    .unwrap_err();
    assert!(e.contains("release refused"), "{e}");

    // The same entries on a log with Kd in its genesis: gated.
    let t = dev_team();
    let (store, root) = genesis_log(&t, "with-kd");
    let rep = LogView::read(&store, &root).unwrap().report().unwrap();
    assert_eq!(rep.dev_runner_since, Some(1));
    let svc = append(
        &t,
        &store,
        &root,
        rel(b"src", vec![img("api", "a1")], None),
        &eng,
    )
    .unwrap();
    let e = gate(&store, &root, &EntryBody::RunStaging { release_seq: svc }).unwrap_err();
    assert!(
        e.contains("run_staging refused") && e.contains("no dev_passed"),
        "{e}"
    );
}

#[test]
fn formats_71_162_release_needs_exactly_one_box_image_when_measured() {
    let t = dev_team();
    let (store, root) = genesis_log(&t, "box-image");
    let refused = |b: EntryBody| {
        let e = gate(&store, &root, &b).expect_err("refused");
        assert!(e.contains("release refused"), "{e}");
    };
    refused(rel(b"s", vec![img("api", "a")], Some(pcrs())));
    refused(rel(
        b"s",
        vec![img("box", "b"), img("box", "c")],
        Some(pcrs()),
    ));
    refused(rel(b"s", vec![img("box", "b"), img("api", "a")], None));
    refused(rel(
        b"s",
        vec![
            img("box", "b"),
            img("pb-box-client", "c"),
            img("pb-box-client", "d"),
        ],
        Some(pcrs()),
    ));
    assert_eq!(
        gate(
            &store,
            &root,
            &rel(
                b"s",
                vec![img("box", "b"), img("pb-box-client", "c")],
                Some(pcrs())
            )
        ),
        Ok(())
    );
    // PERMANENT NEGATIVE (signing-box #4): the same box release without
    // box_config_sha256/box_main, valid before #4, is refused past the ceiling.
    let e = gate(
        &store,
        &root,
        &rel_bare(
            b"s",
            vec![img("box", "b"), img("pb-box-client", "c")],
            Some(pcrs()),
        ),
    )
    .expect_err("a box release without its fields is refused");
    assert!(e.contains("box_config_sha256"), "{e}");
    assert_eq!(
        gate(&store, &root, &rel(b"s", vec![img("api", "a")], None)),
        Ok(())
    );
}

/// The CLI refuses at every step a run_staging without dev_passed: draft, add (a hand-made
/// draft), check and publish (a draft signed elsewhere).
#[test]
fn formats_71_161_cli_refuses_run_staging_at_every_step() {
    let t = dev_team();
    let name = "cli-dev-gate";
    let (store, root) = genesis_log(&t, name);
    let dir = std::env::temp_dir().join(format!("caphub-release-{name}-{}", std::process::id()));
    let svc = append(
        &t,
        &store,
        &root,
        rel(b"src", vec![img("api", "a1")], None),
        &["engineer-1", "engineer-2"],
    )
    .unwrap();
    let out = tmp("cli-dev-gate-out");
    let p = |f: &str| out.join(f).display().to_string();
    let log = [
        "--store".to_string(),
        dir.display().to_string(),
        "--trust-root".to_string(),
        root.0.clone(),
    ];
    let seq = svc.to_string();
    let mut draft_args: Vec<String> = vec!["draft".into()];
    draft_args.extend(log.iter().cloned());
    draft_args.extend([
        "--out".into(),
        p("d.json"),
        "run-staging".into(),
        "--release-seq".into(),
        seq.clone(),
    ]);
    let e = sign_owned(draft_args).expect_err("draft");
    assert!(e.1.contains("run_staging refused"), "{e:?}");
    assert!(!out.join("d.json").exists());

    // A hand-made draft (as from an older tool) is refused when signed, checked and published.
    let view = LogView::read(&store, &root).unwrap();
    let mut d = draft::next(&view, EntryBody::RunStaging { release_seq: svc }, T0).unwrap();
    draft::write(&out.join("d.json"), &d).unwrap();
    let k = out.join("engineer-1.key");
    // Any key file: the refusal comes before the signer is even looked up.
    keys::keygen("engineer-1", &k, &out.join("engineer-1.usb.key")).unwrap();
    let mut add: Vec<String> = vec![
        "add".into(),
        "--draft".into(),
        p("d.json"),
        "--expect-signing-sha256".into(),
        hash_of(&out.join("d.json")),
        "--key".into(),
        k.display().to_string(),
    ];
    add.extend(log.iter().cloned());
    let e = sign_owned(add).expect_err("add");
    assert!(e.1.contains("run_staging refused"), "{e:?}");
    t.sign(&mut d, &["engineer-1", "engineer-2"]);
    draft::write(&out.join("signed.json"), &d).unwrap();
    let mut check: Vec<String> = vec!["check".into(), "--draft".into(), p("signed.json")];
    check.extend(log.iter().cloned());
    let e = sign_owned(check).expect_err("check");
    assert!(e.1.contains("run_staging refused"), "{e:?}");
    let mut publ: Vec<String> = vec![
        "publish".into(),
        "--draft".into(),
        p("signed.json"),
        "--resign-out".into(),
        p("r.json"),
    ];
    publ.extend(log.iter().cloned());
    let e = sign_owned(publ).expect_err("publish");
    assert!(e.1.contains("run_staging refused"), "{e:?}");
    assert_eq!(
        LogView::read(&store, &root)
            .unwrap()
            .report()
            .unwrap()
            .head_seq,
        svc,
        "nothing landed"
    );
}

// (release's request): a server_enroll readers APPLY but that enrols nothing
// (already_enrolled, key_in_use) passes the dry-run, and `sign check` must say it takes no effect.
#[test]
fn formats_71_26_check_warns_on_an_enrolment_that_enrols_nothing() {
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    let spki = |_: u8| {
        let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        B64u::encode(kp.public_key().as_der().unwrap().as_ref())
    };
    let (k1, k2) = (spki(1), spki(2));
    let t = Team::new();
    let (store, root) = genesis_log(&t, "enrol-noop");
    let eng = ["engineer-1", "engineer-2"];
    let dry = |body: EntryBody| {
        let view = LogView::read(&store, &root).unwrap();
        let mut e = draft::next(&view, body, T0).unwrap();
        t.sign(&mut e, &eng);
        view.dry_run(&draft::bytes(&e).unwrap(), T0 + 1)
            .expect("readers apply it")
    };
    // A first enrolment takes effect: no warning.
    let first = kinds::server_enroll("pb-box-client", "172.24.200.10", &k1).unwrap();
    assert_eq!(crate::log::no_effect_warning(&dry(first.clone())), None);
    append(&t, &store, &root, first.clone(), &eng).unwrap();
    // The same server again, and another server with the same key: valid, enrol nothing.
    let w = crate::log::no_effect_warning(&dry(first)).expect("already enrolled warns");
    assert!(
        w.contains("already_enrolled") && w.contains("pb-box-client"),
        "{w}"
    );
    let other = kinds::server_enroll("pb-other", "172.24.200.30", &k1).unwrap();
    let w = crate::log::no_effect_warning(&dry(other)).expect("key in use warns");
    assert!(w.contains("key_in_use") && w.contains("pb-other"), "{w}");
    // A new server with its own key takes effect; revoking a server that is not enrolled does not.
    let fresh = kinds::server_enroll("pb-other", "172.24.200.30", &k2).unwrap();
    assert_eq!(crate::log::no_effect_warning(&dry(fresh)), None);
    let w = crate::log::no_effect_warning(&dry(kinds::server_revoke("pb-nobody").unwrap()))
        .expect("revoke of a server that is not enrolled warns");
    assert!(w.contains("not_enrolled"), "{w}");
}

/// A well-formed box-main for box releases in tests.
fn box_main() -> pb_formats::releaselog::BoxMain {
    pb_formats::releaselog::BoxMain {
        sha256: Hash32::of(b"box-main exe"),
        arch: "x86_64-unknown-linux-gnu".into(),
        inputs_sha256: Hash32::of(b"box-main inputs"),
        features: vec!["nitro".into()],
    }
}

#[test]
fn formats_71_186_box_release_names_its_config_and_box_main() {
    use crate::kinds::{release, LogName, ReleaseInput};
    let root = Hash32::of(b"root");
    let cfg = dev_cfg();
    let r = |ms: &[pb_formats::releaselog::BuildManifest],
             bm: Option<pb_formats::releaselog::BoxMain>| {
        release(&ReleaseInput {
            component: "box",
            version: "0.3.0",
            source_sha256: Hash32::of(b"src"),
            manifests: ms,
            enclave_image: ms.iter().any(|m| m.image == "box").then_some("box"),
            build_record: None,
            log: LogName::Dev,
            trust_root: &root,
            box_config: &cfg,
            previous_mode_a: None,
            box_main: bm,
        })
    };
    let boxes = vec![manifest("box", &root), manifest("door", &root)];
    let EntryBody::Release {
        box_config_sha256,
        box_main: got,
        ..
    } = r(&boxes, Some(box_main())).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        box_config_sha256,
        Some(Hash32::of(&cfg)),
        "the committed config's sha256"
    );
    assert_eq!(got, Some(box_main()));
    let e = r(&boxes, None).unwrap_err().to_string();
    assert!(e.contains("--box-main"), "{e}");
    let other = vec![manifest("door", &root)];
    let e = r(&other, Some(box_main())).unwrap_err().to_string();
    assert!(e.contains("box release only"), "{e}");
    let EntryBody::Release {
        box_config_sha256,
        box_main: got,
        ..
    } = r(&other, None).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (box_config_sha256, got),
        (None, None),
        "a non-box release carries neither"
    );
    // A malformed box-main is refused by pb-releaselog's own rule.
    let mut bad = box_main();
    bad.arch = "x86 64".into();
    assert!(r(&boxes, Some(bad)).is_err());
}

/// The AWS Nitro Enclaves root (public), as caphub-verify embeds it.
const NITRO_ROOT_PEM: &str =
    include_str!("../../caphub-verify/roots/aws-nitro-enclaves-root-g1.pem");

/// Amazon Root CA 1-4 (public), concatenated, as a staging/prod box config pins them.
fn amazon_roots_pem() -> String {
    (1..=4)
        .map(|n| {
            std::fs::read_to_string(format!(
                "{}/../caphub-verify/tests/vectors/amazon-roots/AmazonRootCA{n}.pem",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        })
        .collect()
}

#[test]
fn formats_71_194_signing_a_box_release_needs_its_config_with_exactly_amazon_roots() {
    use crate::kinds::{release, LogName, ReleaseInput};
    use caphub_verify::awsroots::release_box_config_gate as gate;
    let root = Hash32::of(b"root");
    let draft_for = |cfg: &[u8]| {
        release(&ReleaseInput {
            component: "box",
            version: "0.3.0",
            source_sha256: Hash32::of(b"src"),
            manifests: &[manifest("box", &root)],
            enclave_image: Some("box"),
            build_record: None,
            log: LogName::Dev,
            trust_root: &root,
            box_config: cfg,
            previous_mode_a: None,
            box_main: Some(box_main()),
        })
    };
    let cfg = dev_cfg();
    let body = draft_for(&cfg).unwrap();
    gate(&body, &root, Some(&cfg)).unwrap();
    let e = gate(&body, &root, None).unwrap_err();
    assert!(e.contains("--box-config FILE"), "{e}");
    let e = gate(&body, &root, Some(b"{}")).unwrap_err();
    assert!(e.contains("is not this Release's box config"), "{e}");
    // PERMANENT NEGATIVE (staging package): a box config that adds the gate's CA to the Amazon
    // roots, drafted for a non-dev-only log, is refused by the signing command's own compiled pin.
    let gate_ca = include_str!("../../caphub-verify/tests/vectors/devroot/root.pem");
    let mut v: serde_json::Value = serde_json::from_slice(&cfg).unwrap();
    v["aws"]["roots_pem"] = format!("{}{gate_ca}", amazon_roots_pem()).into();
    let bad = serde_json::to_vec_pretty(&v).unwrap();
    // Drafting already refuses it (pb-releaselog's shared create-time rule)...
    let e = draft_for(&bad).unwrap_err().to_string();
    assert!(e.contains("Amazon Root CA 1-4"), "{e}");
    // ...and the signing gate's own compiled pin refuses a body that names it anyway.
    let mut bad_body = body.clone();
    if let EntryBody::Release {
        box_config_sha256, ..
    } = &mut bad_body
    {
        *box_config_sha256 = Some(Hash32::of(&bad));
    }
    let e = gate(&bad_body, &root, Some(&bad)).unwrap_err();
    assert!(e.contains("Amazon Root CA 1-4"), "{e}");
    let staging = Hash32("f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9".into());
    assert!(gate(&bad_body, &staging, Some(&bad)).is_err());
    // A non-box entry takes no --box-config.
    let door = release(&ReleaseInput {
        component: "door",
        version: "0.3.0",
        source_sha256: Hash32::of(b"src"),
        manifests: &[manifest("door", &root)],
        enclave_image: None,
        build_record: None,
        log: LogName::Dev,
        trust_root: &root,
        box_config: &cfg,
        previous_mode_a: None,
        box_main: None,
    })
    .unwrap();
    gate(&door, &root, None).unwrap();
    assert!(gate(&door, &root, Some(&cfg))
        .unwrap_err()
        .contains("only for a Release"));
}

/// A box config for log root `root` (64 hex) that passes the final shared rule (signing-box
/// d3c61b9) on any log, with `edit` applied to it.
fn rule_cfg(root: &str, edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut v = serde_json::json!({
        "log": "dev",
        "release_log_trust_root_sha256": root,
        "attestation": {"root_pem": NITRO_ROOT_PEM},
        "aws": {
            "region": "eu-central-1",
            "kms_host": "kms.eu-central-1.amazonaws.com",
            "roots_pem": amazon_roots_pem(),
        },
        "listeners": {"keys": {"kind": "vsock", "port": 5000}},
        "outbound": [{"via": {"kind": "vsock", "port": 8000}}],
    });
    edit(&mut v);
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn formats_71_194_box_config_rule_is_keyed_on_the_trust_root() {
    use crate::kinds::box_config_check as check;
    const STAGING: &str = "f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9";
    // Test data only (no library constant holds the dev-only root; only a dev-log build
    // gives it anything, so the dev-only expectations below follow `dev`).
    let devonly_hex = "37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4";
    let staging = Hash32(STAGING.into());
    let devonly = Hash32(devonly_hex.into());
    let dev = pb_releaselog::is_dev_log(&devonly);
    let dev_root = include_str!("../../caphub-verify/tests/vectors/devroot/root.pem");
    assert!(
        check(&staging, &rule_cfg(STAGING, |_| {})).is_ok(),
        "the AWS shape passes"
    );
    // Off a dev-log build the dev-only root named in a config is itself refused.
    assert_eq!(
        check(&devonly, &rule_cfg(devonly_hex, |_| {})).is_ok(),
        dev,
        "and on dev-only (dev {dev})"
    );
    // PERMANENT NEGATIVES on staging's (and a prod-like) root; allowed only under dev-only's root,
    // where the config names the dev-only log.
    type Edit = fn(&mut serde_json::Value, &str);
    let devonly_only: Vec<(&str, Edit)> = vec![
        ("non-AWS attestation root", |v, r| {
            v["attestation"]["root_pem"] = r.into()
        }),
        ("gate CA in the AWS roots", |v, r| {
            v["aws"]["roots_pem"] = format!("{}{r}", amazon_roots_pem()).into()
        }),
        ("gate CA as the AWS roots", |v, r| {
            v["aws"]["roots_pem"] = r.into()
        }),
        ("three Amazon roots", |v, _| {
            let p = amazon_roots_pem();
            let cut = p.match_indices("-----BEGIN").nth(3).unwrap().0;
            v["aws"]["roots_pem"] = p[..cut].into()
        }),
    ];
    for (what, edit) in &devonly_only {
        let e = check(&staging, &rule_cfg(STAGING, |v| edit(v, dev_root)))
            .unwrap_err()
            .to_string();
        assert!(e.contains("box config refused"), "{what}: {e}");
        let prod = Hash32::of(b"prod");
        assert!(
            check(&prod, &rule_cfg(&prod.0, |v| edit(v, dev_root))).is_err(),
            "{what} on prod"
        );
        // PERMANENT NEGATIVE without dev-log.
        let under = check(&devonly, &rule_cfg(devonly_hex, |v| edit(v, dev_root))).is_ok();
        assert_eq!(under, dev, "{what} under dev-only (dev {dev})");
    }
    // Refused on EVERY log (final box design: no stand-in, no source/endpoint, vsock only).
    let everywhere: Vec<(&str, Edit)> = vec![
        ("stand-in key", |v, _| v["standin"] = serde_json::json!({})),
        ("source key", |v, _| {
            v["attestation"]["source"] = "device".into()
        }),
        ("endpoint key", |v, _| {
            v["attestation"]["endpoint"] = "/run/nsm.sock".into()
        }),
        ("no attestation", |v, _| {
            v.as_object_mut().unwrap().remove("attestation");
        }),
        ("dev TLS CA", |v, _| v["aws"]["extra_ca_pem"] = "x".into()),
        ("non-Amazon host", |v, _| {
            v["aws"]["kms_host"] = "gate.internal".into()
        }),
        ("roots as a list", |v, _| {
            v["aws"]["roots_pem"] = serde_json::json!([amazon_roots_pem()])
        }),
        ("tcp listener", |v, _| {
            v["listeners"]["keys"]["kind"] = "tcp".into()
        }),
        ("vsock with addr", |v, _| {
            v["outbound"][0]["via"]["addr"] = "10.0.0.1:443".into()
        }),
    ];
    for (what, edit) in &everywhere {
        for (root, hex) in [(&staging, STAGING), (&devonly, devonly_hex)] {
            let e = check(root, &rule_cfg(hex, |v| edit(v, dev_root)))
                .unwrap_err()
                .to_string();
            assert!(e.contains("box config refused"), "{what} under {hex}: {e}");
        }
    }
    // The config names its log: staging's config is refused for the dev-only log and vice versa.
    assert!(check(&devonly, &rule_cfg(STAGING, |_| {})).is_err());
    assert!(check(&staging, &rule_cfg(devonly_hex, |_| {})).is_err());
    assert!(check(&staging, b"[1]").is_err(), "not an object");
    // And through `draft release`: refused before anything else is read.
    let bad = rule_cfg(STAGING, |v| v["attestation"]["root_pem"] = dev_root.into());
    let e = crate::kinds::release(&crate::kinds::ReleaseInput {
        component: "box",
        version: "0.3.0",
        source_sha256: Hash32::of(b"src"),
        manifests: &[manifest("box", &staging)],
        enclave_image: Some("box"),
        build_record: None,
        log: crate::kinds::LogName::Dev,
        trust_root: &staging,
        box_config: &bad,
        previous_mode_a: None,
        box_main: Some(box_main()),
    })
    .unwrap_err()
    .to_string();
    assert!(e.contains("AWS Nitro root"), "{e}");
}

// ---------- an entry this build cannot read: off switches go on, everything else waits for a void_entry ----------

/// Stores an entry with a field this build cannot read, chained onto `prev` (seq, hash) and signed over its exact
/// bytes; returns its stored hash.
fn put_later(
    t: &Team,
    store: &LocalStore,
    root: &Hash32,
    prev: (u64, &Hash32),
    ids: &[&str],
) -> Hash32 {
    let log = store
        .entry("entries/000000000001.json")
        .unwrap()
        .bytes
        .unwrap();
    let log_id = pb_releaselog::parse_entry(&log).unwrap().log_id;
    assert_eq!(Hash32::of(&log), *root);
    let mut e = serde_json::json!({"v": 1, "log_id": log_id, "seq": prev.0 + 1, "prev_hash": prev.1,
        "created_at": T0, "signatures": [],
        "body": {"kind": "server_revoke", "server_id": ids.join("-"), "a_later_field": 1}});
    let msg = pb_formats::canonical::canonical_bytes(&e).unwrap();
    let sigs: Vec<_> = ids
        .iter()
        .map(|id| {
            serde_json::json!({"signer": id, "alg": "ml-dsa65",
                "sig": B64u::encode(&t.k(id).sign(&msg).unwrap())})
        })
        .collect();
    e["signatures"] = sigs.into();
    let bytes = pb_formats::canonical::canonical_bytes(&e).unwrap();
    for k in 1.. {
        if store
            .put_if_absent(&pb_releaselog::entry_key(k), &bytes)
            .unwrap()
            == Put::Created
        {
            break;
        }
    }
    Hash32::of(&bytes)
}

/// The key file of a test key.
fn key_file(dir: &std::path::Path, id: &str) -> String {
    use std::os::unix::fs::OpenOptionsExt;
    let seed = hex::decode(Hash32::of(id.as_bytes()).0).unwrap();
    let f = serde_json::json!({"v": 1, "id": id, "alg": SigAlg::MlDsa65, "seed": B64u::encode(&seed),
        "public_key": B64u::encode(key(id).public_key())});
    let p = dir.join(format!("{id}.key"));
    let out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&p)
        .unwrap();
    serde_json::to_writer(out, &f).unwrap();
    p.display().to_string()
}

/// The exit code of each step of one draft (draft, add, check, publish); the first failure other than 9 ends it.
fn steps(
    store: &LocalStore,
    root: &Hash32,
    dir: &std::path::Path,
    kind: &[&str],
    id: &str,
) -> Vec<(u8, String)> {
    let s = |f: &str| dir.join(f).display().to_string();
    let (d, resign, mirror) = (
        s("draft.json"),
        s("resign.json"),
        store.dir().display().to_string(),
    );
    let log = ["--store", mirror.as_str(), "--trust-root", root.0.as_str()];
    let k = key_file(dir, id);
    let mut out = Vec::new();
    for step in ["draft", "add", "check", "publish"] {
        let hash = if step == "add" {
            hash_of(&dir.join("draft.json"))
        } else {
            String::new()
        };
        let r = match step {
            "draft" => sign(&[&["draft", "--out", &d][..], &log, kind].concat()),
            "add" => sign(
                &[
                    &[
                        "add",
                        "--draft",
                        &d,
                        "--expect-signing-sha256",
                        &hash,
                        "--key",
                        &k,
                    ][..],
                    &log,
                ]
                .concat(),
            ),
            "check" => sign(&[&["check", "--draft", &d][..], &log].concat()),
            _ => sign(
                &[
                    &["publish", "--draft", &d, "--resign-out", &resign][..],
                    &log,
                ]
                .concat(),
            ),
        };
        let r = r.err().unwrap_or_default();
        let go_on = r.0 == 0 || r.0 == crate::cli::EXIT_HALT_PARTIAL;
        out.push(r);
        if !go_on {
            break;
        }
    }
    out
}

const OFF: [&str; 5] = ["off", "--scope", "all", "--reason-code", "drill"];

fn codes(steps: &[(u8, String)]) -> Vec<u8> {
    steps.iter().map(|(c, _)| *c).collect()
}

#[test]
fn an_off_switch_after_an_unreadable_entry_works_and_never_exits_0() {
    let t = Team::new();
    let (store, root) = genesis_log(&t, "off-partial");
    let bad = put_later(&t, &store, &root, (1, &root), &["engineer-1"]);
    let off = kinds::off_switch(SwitchScope::All, "drill").unwrap();
    let v = LogView::read(&store, &root).unwrap();
    let line = crate::cli::partial_off(&v, &off).unwrap();
    assert!(
        line.starts_with("THIS OFF SWITCH MAY NOT REACH EVERY BOX: "),
        "{line}"
    );
    assert!(
        line.contains(&bad.0) && line.contains("PRIVATE HALT COMMAND"),
        "{line}"
    );

    let got = steps(&store, &root, &tmp("off-partial-files"), &OFF, "manager-1");
    assert_eq!(codes(&got), [9, 9, 9, 9], "{got:?}");
    let v = LogView::read(&store, &root).unwrap();
    assert_eq!(v.report().unwrap().switched_off, [SwitchScope::All]);
    assert!(v.unsettled().is_some(), "one key settles nothing");
}

#[test]
fn an_off_switch_on_a_readable_log_exits_0() {
    let t = Team::new();
    let (store, root) = genesis_log(&t, "off-plain");
    let got = steps(&store, &root, &tmp("off-plain-files"), &OFF, "manager-1");
    assert_eq!(codes(&got), [0, 0, 0, 0], "{got:?}");
}

#[test]
fn publishing_an_off_switch_that_an_unreadable_entry_overtook_exits_9() {
    let t = Team::new();
    let (store, root) = genesis_log(&t, "off-overtaken");
    let off = kinds::off_switch(SwitchScope::All, "drill").unwrap();
    let mut e = draft::next(&LogView::read(&store, &root).unwrap(), off, T0).unwrap();
    t.sign(&mut e, &["manager-1"]);
    put_later(&t, &store, &root, (1, &root), &["engineer-1"]);
    let d = tmp("off-overtaken-files");
    let s = |f: &str| d.join(f).display().to_string();
    draft::write(&d.join("off.json"), &e).unwrap();
    let mirror = store.dir().display().to_string();
    let (code, _) = sign(&[
        "publish",
        "--draft",
        &s("off.json"),
        "--resign-out",
        &s("r.json"),
        "--store",
        &mirror,
        "--trust-root",
        &root.0,
    ])
    .unwrap_err();
    assert_eq!(code, crate::cli::EXIT_HALT_PARTIAL);
}

#[test]
fn other_kinds_wait_for_a_void_entry_naming_the_unreadable_one() {
    let t = Team::new();
    let (store, root) = genesis_log(&t, "void-first");
    let on = ["on", "--scope", "all"];
    let void = |h: &Hash32| EntryBody::VoidEntry {
        stored_sha256: h.clone(),
        reason: "a stolen key".into(),
    };
    // A draft file made elsewhere, signed by 2 engineers: the codes of add (by a third), check and publish.
    let run = |body: EntryBody, name: &str| -> Vec<(u8, String)> {
        let d = tmp(name);
        let mut e = draft::next(&LogView::read(&store, &root).unwrap(), body, T0).unwrap();
        t.sign(&mut e, &["engineer-1", "engineer-2"]);
        draft::write(&d.join("draft.json"), &e).unwrap();
        let s = |f: &str| d.join(f).display().to_string();
        let (f, resign, k) = (
            s("draft.json"),
            s("resign.json"),
            key_file(&d, "engineer-3"),
        );
        let mirror = store.dir().display().to_string();
        let log = ["--store", mirror.as_str(), "--trust-root", root.0.as_str()];
        let hash = hash_of(&d.join("draft.json"));
        [
            &[
                "add",
                "--draft",
                &f,
                "--expect-signing-sha256",
                &hash,
                "--key",
                &k,
            ][..],
            &["check", "--draft", &f][..],
            &["publish", "--draft", &f, "--resign-out", &resign][..],
        ]
        .iter()
        .map(|a| sign(&[*a, &log[..]].concat()).err().unwrap_or_default())
        .collect()
    };
    let got = run(void(&root), "void-nothing");
    assert_eq!(codes(&got), [1, 1, 1]);
    assert!(got[0].1.contains("nothing to declare void"), "{got:?}");

    let bad = put_later(&t, &store, &root, (1, &root), &["engineer-1"]);
    let got = steps(&store, &root, &tmp("void-first-on"), &on, "engineer-1");
    assert_eq!(codes(&got), [1]);
    assert!(
        got[0].1.contains(&bad.0) && got[0].1.contains("void_entry"),
        "{got:?}"
    );
    let on_body = kinds::on_switch(SwitchScope::All);
    assert_eq!(codes(&run(on_body.clone(), "void-first-body")), [1, 1, 1]);
    assert_eq!(
        codes(&run(void(&root), "void-other")),
        [1, 1, 1],
        "names another object"
    );

    let got = run(void(&bad), "void-good");
    assert_eq!(codes(&got), [0, 0, 0], "{got:?}");
    assert!(LogView::read(&store, &root).unwrap().unsettled().is_none());
    assert_eq!(codes(&run(on_body.clone(), "void-after")), [0, 0, 0]);

    // The key writes on: its holder can be taken out of the key set without a void_entry first, and nothing else.
    let v = LogView::read(&store, &root).unwrap();
    let (seq, head) = v.head().unwrap();
    put_later(&t, &store, &root, (seq, &head.clone()), &["engineer-1"]);
    assert_eq!(codes(&run(on_body, "keyset-on")), [1, 1, 1]);
    let mut members = t.members();
    let stolen = members.iter_mut().find(|m| m.id == "engineer-1").unwrap();
    stolen.public_key = B64u::encode(key("engineer-1-new").public_key());
    let (body, _) = kinds::key_set(&v, members).unwrap();
    assert_eq!(codes(&run(body, "keyset")), [0, 0, 0]);
    assert!(
        LogView::read(&store, &root).unwrap().unsettled().is_some(),
        "a void_entry still has to come"
    );
}

// ---------- only a release that signs its box config can be activated ----------

#[test]
fn activation_needs_a_release_that_signs_its_box_config() {
    let t = Team::new();
    let (store, root) = genesis_log(&t, "activate-config");
    let seq = append(
        &t,
        &store,
        &root,
        release_body(),
        &["engineer-1", "engineer-2"],
    )
    .unwrap();
    let body = EntryBody::Activation {
        release_seq: seq,
        pcr0: pcrs().pcr0,
        fast_lane: false,
        reason: None,
    };
    let good = LogView::read(&store, &root).unwrap().report().unwrap();
    assert!(kinds::admission(&good, &body).is_ok());
    // A log this old cannot be made here (readers refuse such a release past the ceiling), so the report is edited;
    // the real one is in `cli_sign_old_release.rs`.
    for (config, main) in [(false, true), (true, false), (false, false)] {
        let mut r = good.clone();
        let seen = r.releases.get_mut(&seq).unwrap();
        if !config {
            seen.box_config_sha256 = None;
        }
        if !main {
            seen.box_main = None;
        }
        let e = kinds::admission(&r, &body).unwrap_err().to_string();
        assert!(
            e.contains(&format!("release {seq} signs no box config")),
            "{config} {main}: {e}"
        );
        // Nothing else about that release is refused by this rule.
        let off = kinds::off_switch(SwitchScope::All, "x").unwrap();
        assert!(kinds::admission(&r, &off).is_ok());
    }
}

// ---------- integrations ----------

/// An integration readers accept (its TLS root is only DER-shaped).
fn integration_body() -> EntryBody {
    use pb_formats::integration::*;
    EntryBody::Integration {
        integration: Box::new(Integration {
            exchange: pb_formats::Exchange::Bybit,
            hosts: vec![IntegrationHost {
                api: "api.exchange.example".into(),
                private_stream: None,
                tls_roots: vec![B64u::encode(&[0x30, 1, 1])],
            }],
            settle_window_ms: 15_000,
            recv_window_ms: None,
            not_definite: vec![],
            refuse_permissions: vec!["withdraw".into()],
        }),
    }
}

#[test]
fn staging_runs_and_passes_an_integration_and_nothing_else_takes_its_seq() {
    // A log with a dev runner: no dev_passed can exist for an integration, and none is asked for.
    let t = dev_team();
    let (store, root) = genesis_log(&t, "staging-integration");
    let eng = ["engineer-1", "engineer-2"];
    let seq = append(&t, &store, &root, integration_body(), &eng).unwrap();
    let out = tmp("staging-integration-out");
    let path = |f: &str| out.join(f).display().to_string();
    std::fs::write(out.join("report"), b"all passed").unwrap();
    let (dir, report, seq) = (
        store.dir().display().to_string(),
        path("report"),
        seq.to_string(),
    );
    let log = ["--store", dir.as_str(), "--trust-root", root.0.as_str()];
    let draft = |f: &str, kind: &[&str]| {
        let out = path(f);
        sign(&[&["draft", "--out", &out][..], &log, kind].concat())
    };
    let publish = |f: &str, ids: &[&str]| {
        let mut e = draft::read(&out.join(f)).unwrap();
        t.sign(&mut e, ids);
        draft::write(&out.join(f), &e).unwrap();
        let (d, r) = (path(f), path("resign.json"));
        sign(&[&["publish", "--draft", &d, "--resign-out", &r][..], &log].concat())
    };
    draft("run.json", &["run-staging", "--release-seq", &seq]).unwrap();
    publish("run.json", &eng).unwrap();
    draft(
        "passed.json",
        &["staging-passed", "--release-seq", &seq, "--report", &report],
    )
    .unwrap();
    publish("passed.json", &["staging-runner"]).unwrap();
    assert_eq!(LogView::read(&store, &root).unwrap().head().unwrap().0, 4);

    for kind in ["run-production", "watcher-version", "activate"] {
        let (code, msg) = draft("r.json", &[kind, "--release-seq", &seq]).expect_err(kind);
        assert_eq!(code, crate::cli::EXIT_REFUSED, "{kind}");
        assert_eq!(
            msg,
            format!("seq {seq} is not a valid release entry"),
            "{kind}"
        );
    }
    // A seq that is neither a release nor an integration.
    for kind in [
        &["run-staging", "--release-seq", "3"][..],
        &["staging-passed", "--release-seq", "3", "--report", &report],
    ] {
        let (code, msg) = draft("r.json", kind).expect_err("seq 3");
        assert_eq!(code, crate::cli::EXIT_REFUSED);
        assert_eq!(msg, "seq 3 is not a valid release entry");
    }
}
