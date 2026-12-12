//! Release pin files for the ledger (FORMATS §49.6–49.8): `release/ledger-root-key.<env>.json`
//! (`LedgerRootKeyPin`) and `release/ledger-anchor.<env>.json` (`LedgerAnchorPin`), written as
//! canonical JSON. They are built into `caphub verify` releases and change only through a reviewed
//! release; the tool makes and checks them, a merge request lands them.

use pb_formats::canonical::canonical_bytes;
use pb_formats::ledger::{AnchorDeployment, LedgerAnchorPin, LedgerRootKeyPin};
use pb_formats::{B64u, Hash32, FORMAT_VERSION};
use sha3::{Digest, Keccak256};

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum PinError {
    #[error("{0}")]
    Bad(String),
}

fn bad<T>(m: impl Into<String>) -> Result<T, PinError> {
    Err(PinError::Bad(m.into()))
}

/// The ledger environments (§49.8) and their chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Env {
    Local,
    Dev,
    Staging,
    Prod,
}

impl Env {
    pub fn parse(s: &str) -> Result<Self, PinError> {
        Ok(match s {
            "local" => Env::Local,
            "dev" => Env::Dev,
            "staging" => Env::Staging,
            "prod" => Env::Prod,
            _ => {
                return bad(format!(
                    "unknown environment {s:?} (local, dev, staging, prod)"
                ))
            }
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Env::Local => "local",
            Env::Dev => "dev",
            Env::Staging => "staging",
            Env::Prod => "prod",
        }
    }
    /// 31337 local (anvil), 80002 `dev`/staging (Polygon Amoy), 137 production (Polygon PoS).
    pub fn chain_id(self) -> u64 {
        match self {
            Env::Local => 31337,
            Env::Dev | Env::Staging => 80002,
            Env::Prod => 137,
        }
    }
    /// pb-ledger's log id for this environment (`EpochRootStatement.log_id`).
    pub fn ledger_log_id(self) -> String {
        format!("pb-ledger-{}", self.name())
    }
    pub fn root_key_file(self) -> String {
        format!("ledger-root-key.{}.json", self.name())
    }
    pub fn anchor_file(self) -> String {
        format!("ledger-anchor.{}.json", self.name())
    }
}

/// DER SubjectPublicKeyInfo prefix of an ML-DSA-65 key (OID 2.16.840.1.101.3.4.3.18), as KMS
/// `GetPublicKey` returns it; the raw FIPS 204 key follows.
const ML_DSA_65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// The raw ML-DSA-65 public key from raw bytes or KMS's DER SPKI.
pub fn raw_ml_dsa_65(key: &[u8]) -> Result<Vec<u8>, PinError> {
    let raw = match key.len() {
        n if n == pb_releaselog::ML_DSA_65_PUBLIC_KEY_LEN => key,
        n if n == ML_DSA_65_SPKI_PREFIX.len() + pb_releaselog::ML_DSA_65_PUBLIC_KEY_LEN
            && key.starts_with(&ML_DSA_65_SPKI_PREFIX) =>
        {
            &key[ML_DSA_65_SPKI_PREFIX.len()..]
        }
        _ => {
            return bad("not an ML-DSA-65 public key (raw 1952 bytes or DER SubjectPublicKeyInfo)")
        }
    };
    Ok(raw.to_vec())
}

/// `ledger-root-key.<env>.json` for the KMS-held root key.
pub fn root_key_pin(
    env: Env,
    public_key: &[u8],
    kms_key_arn: &str,
) -> Result<LedgerRootKeyPin, PinError> {
    let raw = raw_ml_dsa_65(public_key)?;
    let arn_ok = kms_key_arn.starts_with("arn:aws:kms:")
        && kms_key_arn.contains(":key/")
        && kms_key_arn.len() <= 256
        && kms_key_arn.bytes().all(|b| b.is_ascii_graphic());
    if !arn_ok {
        return bad("kms_key_arn must be a KMS key ARN (arn:aws:kms:…:key/…)");
    }
    // §71.49: a fresh pin holds its first key from epoch 1 (rotation appends: [`root_key_rotate`]).
    Ok(LedgerRootKeyPin {
        v: FORMAT_VERSION,
        log_id: env.ledger_log_id(),
        keys: vec![pb_formats::ledger::LedgerRootKey {
            from_epoch: 1,
            root_key_id: Hash32::of(&raw),
            public_key: B64u::encode(&raw),
            kms_key_arn: kms_key_arn.into(),
        }],
    })
}

/// Checks a committed root-key pin for `env` (§71.49, §71.54): its log, at least one key, the first from epoch 1,
/// `from_epoch` strictly increasing, each key a raw ML-DSA-65 key whose `root_key_id` is its SHA-256, no key twice.
pub fn check_root_key_pin(env: Env, pin: &LedgerRootKeyPin) -> Result<(), PinError> {
    if pin.v != FORMAT_VERSION || pin.log_id != env.ledger_log_id() {
        return bad(format!(
            "the root-key pin is not a v{FORMAT_VERSION} pin for {}",
            env.ledger_log_id()
        ));
    }
    let Some(first) = pin.keys.first() else {
        return bad("the root-key pin lists no key");
    };
    if first.from_epoch != 1 {
        return bad("the first root key starts at epoch 1");
    }
    let mut seen = std::collections::BTreeSet::new();
    for (i, k) in pin.keys.iter().enumerate() {
        let raw = k
            .public_key
            .decode()
            .map_err(|_| PinError::Bad("a root key is not base64url".into()))?;
        if raw.len() != 1952 || Hash32::of(&raw) != k.root_key_id {
            return bad("a root key is not a raw ML-DSA-65 key matching its root_key_id");
        }
        if !seen.insert(k.root_key_id.0.clone()) {
            return bad("a root key is listed twice (§71.54)");
        }
        if i > 0 && k.from_epoch <= pin.keys[i - 1].from_epoch {
            return bad("root keys' from_epoch must strictly increase");
        }
    }
    Ok(())
}

/// A rotated root-key pin (§71.49): `previous` plus the new key from `from_epoch`.
pub fn root_key_rotate(
    env: Env,
    previous: &LedgerRootKeyPin,
    from_epoch: u64,
    public_key: &[u8],
    kms_key_arn: &str,
) -> Result<LedgerRootKeyPin, PinError> {
    check_root_key_pin(env, previous)?;
    let new = root_key_pin(env, public_key, kms_key_arn)?;
    let mut pin = previous.clone();
    let mut key = new.keys[0].clone();
    key.from_epoch = from_epoch;
    pin.keys.push(key);
    check_root_key_pin(env, &pin)?;
    Ok(pin)
}

/// EIP-55 checksummed form of a 20-byte address given as 40 hex digits (any case) after `0x`.
pub fn eip55(address: &str) -> Result<String, PinError> {
    let hex = address
        .strip_prefix("0x")
        .ok_or_else(|| PinError::Bad("address must start with 0x".into()))?;
    if hex.len() != 40 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return bad("address must be 0x and 40 hex digits");
    }
    let lower = hex.to_ascii_lowercase();
    let h = Keccak256::digest(lower.as_bytes());
    let out: String = lower
        .chars()
        .enumerate()
        .map(|(i, c)| {
            let nibble = (h[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0x0f;
            if c.is_ascii_alphabetic() && nibble >= 8 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect();
    Ok(format!("0x{out}"))
}

/// A contract address must already be in its EIP-55 form, so a typo in one character is caught
/// rather than silently pinned.
fn check_contract(contract: &str) -> Result<(), PinError> {
    let checksummed = eip55(contract)?;
    if checksummed != contract {
        return bad(format!(
            "{contract} is not EIP-55 checksummed (expected {checksummed})"
        ));
    }
    if contract[2..].bytes().all(|b| b == b'0') {
        return bad("the zero address is not a contract");
    }
    Ok(())
}

/// The first `ledger-anchor.<env>.json`: one deployment from epoch 1 (§71.25).
pub fn anchor_pin(env: Env, contract: &str) -> Result<LedgerAnchorPin, PinError> {
    check_contract(contract)?;
    Ok(LedgerAnchorPin {
        v: FORMAT_VERSION,
        log_id: env.ledger_log_id(),
        deployments: vec![AnchorDeployment {
            from_epoch: 1,
            chain_id: env.chain_id(),
            contract: contract.into(),
        }],
    })
}

/// Checks a committed anchor pin for `env`: its log and chain, EIP-55 contracts, the first deployment
/// from epoch 1, `from_epoch` strictly increasing, no contract twice (§71.25).
pub fn check_anchor_pin(env: Env, pin: &LedgerAnchorPin) -> Result<(), PinError> {
    if pin.v != FORMAT_VERSION || pin.log_id != env.ledger_log_id() {
        return bad(format!(
            "the anchor pin is not a v{FORMAT_VERSION} pin for {} (log {})",
            env.ledger_log_id(),
            pin.log_id
        ));
    }
    let Some(first) = pin.deployments.first() else {
        return bad("the anchor pin lists no deployment");
    };
    if first.from_epoch != 1 {
        return bad("the first anchor deployment starts at epoch 1");
    }
    let mut seen = std::collections::BTreeSet::new();
    for (i, d) in pin.deployments.iter().enumerate() {
        check_contract(&d.contract)?;
        // FORMATS §71.61: each deployment names its chain. This writer only knows the env's chain.
        if d.chain_id != env.chain_id() {
            return bad(format!(
                "deployment from epoch {} is on chain {}, not {}",
                d.from_epoch,
                d.chain_id,
                env.chain_id()
            ));
        }
        if !seen.insert(d.contract.as_str()) {
            return bad(format!("contract {} is listed twice", d.contract));
        }
        if i > 0 && d.from_epoch <= pin.deployments[i - 1].from_epoch {
            return bad("anchor deployments' from_epoch must strictly increase");
        }
    }
    Ok(())
}

/// A rotated anchor pin (§71.25): `previous` with a new deployment of `contract` from `from_epoch`.
/// The replacement contract must have been deployed with `startN` = `from_epoch`, chained to the last
/// good anchor on the previous contract; that is checked on chain by verifiers, not here.
pub fn anchor_rotate(
    env: Env,
    previous: &LedgerAnchorPin,
    from_epoch: u64,
    contract: &str,
) -> Result<LedgerAnchorPin, PinError> {
    check_anchor_pin(env, previous)?;
    let mut pin = previous.clone();
    pin.deployments.push(AnchorDeployment {
        from_epoch,
        chain_id: env.chain_id(),
        contract: contract.into(),
    });
    check_anchor_pin(env, &pin)?;
    Ok(pin)
}

/// The file bytes: canonical JSON and a newline.
pub fn file_bytes<T: serde::Serialize>(pin: &T) -> Vec<u8> {
    let mut b = canonical_bytes(pin).expect("pins canonicalise");
    b.push(b'\n');
    b
}
