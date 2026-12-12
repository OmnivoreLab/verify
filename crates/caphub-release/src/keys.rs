//! Signing keys (FORMATS §7, §13.8, §61.8).
//!
//! Two kinds of signer, both behind [`Signer`]:
//! - [`SoftwareKey`]: a software ML-DSA-65 key held as its 32-byte seed in a key file. The file is
//!   created 0600, refused anywhere inside a git work tree (no private key ever enters git), and
//!   written twice by [`keygen`]: the primary copy and the USB backup.
//! - [`ExternalSigner`]: any device (hardware key, HSM bridge) driven as a process: the signing
//!   bytes go to its stdin, it prints one base64url signature on stdout. The tool never trusts the
//!   output: every signature is verified against the member's public key and algorithm before use.
//!   Which device holds production keys is decision L4; this interface leaves it open.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use pb_formats::common::B64u;
use pb_formats::releaselog::SigAlg;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const SEED_LEN: usize = 32;
/// ML-DSA-65 signature length (FIPS 204).
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
/// Largest signer output read (a signature plus a newline is far below this).
const MAX_SIGNER_OUTPUT: u64 = 16 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
    #[error("{0} is inside a git work tree ({1}); private keys never go near git")]
    InGitTree(String, String),
    #[error("{0} is readable by other users; chmod 600 it")]
    TooOpen(String),
    #[error("{0} already exists; refusing to overwrite a key")]
    Exists(String),
    #[error("{0} is not a key file: {1}")]
    BadFile(String, String),
    #[error("the seed does not make a valid ML-DSA-65 key")]
    Seed,
    #[error("the random source failed")]
    Rng,
    #[error("signing failed")]
    Sign,
    #[error("signer {id}: {why}")]
    External { id: String, why: String },
    #[error("signer {0}: its signature does not verify under its public key")]
    BadSignature(String),
}

/// Something that can sign release-log entries as one key-set member.
pub trait Signer {
    /// The key-set member id this key signs as (e.g. `engineer-1`).
    fn id(&self) -> &str;
    fn alg(&self) -> SigAlg;
    /// The raw public key (as listed in the key set).
    fn public_key(&self) -> &[u8];
    /// A signature over `msg` (the entry's signing bytes). Callers verify it before use.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError>;
}

/// The key file: secret, never in git.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    v: u16,
    id: String,
    alg: SigAlg,
    /// The ML-DSA-65 seed ξ.
    seed: B64u,
    /// For a quick check that the file and the key set agree.
    public_key: B64u,
}

/// A software ML-DSA-65 key.
pub struct SoftwareKey {
    id: String,
    kp: PqdsaKeyPair,
    public_key: Vec<u8>,
}

impl std::fmt::Debug for SoftwareKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftwareKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl SoftwareKey {
    pub fn from_seed(id: &str, seed: &[u8; SEED_LEN]) -> Result<Self, KeyError> {
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).map_err(|_| KeyError::Seed)?;
        let public_key = kp.public_key().as_ref().to_vec();
        if public_key.len() != pb_releaselog::ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(KeyError::Seed);
        }
        Ok(SoftwareKey {
            id: id.to_string(),
            kp,
            public_key,
        })
    }

    /// Load a key file: refused if it sits in a git work tree or other users can read it.
    pub fn load(path: &Path) -> Result<Self, KeyError> {
        refuse_git_tree(path)?;
        refuse_open_permissions(path)?;
        Self::parse_file(path)
    }

    /// Read and check a key file's content (no location or permission checks).
    fn parse_file(path: &Path) -> Result<Self, KeyError> {
        let shown = path.display().to_string();
        let bytes =
            Zeroizing::new(std::fs::read(path).map_err(|e| KeyError::Io(shown.clone(), e))?);
        let f: KeyFile = serde_json::from_slice(&bytes)
            .map_err(|e| KeyError::BadFile(shown.clone(), e.to_string()))?;
        if f.v != 1 || f.alg != SigAlg::MlDsa65 {
            return Err(KeyError::BadFile(
                shown,
                "unsupported version or algorithm".into(),
            ));
        }
        let raw = Zeroizing::new(f.seed.decode().unwrap_or_default());
        let mut f = f;
        f.seed.0.zeroize();
        let seed: Zeroizing<[u8; SEED_LEN]> = Zeroizing::new(
            raw.as_slice()
                .try_into()
                .map_err(|_| KeyError::BadFile(shown.clone(), "seed is not 32 bytes".into()))?,
        );
        let key = SoftwareKey::from_seed(&f.id, &seed)?;
        if f.public_key.decode().ok().as_deref() != Some(key.public_key()) {
            return Err(KeyError::BadFile(
                shown,
                "public key does not match the seed".into(),
            ));
        }
        Ok(key)
    }
}

impl SoftwareKey {
    /// The same key signing as another key-set member id. Only for a key the key set lists under
    /// several ids (one engineer id and one manager id, FORMATS §18.2): the caller checks that
    /// `id` names a member holding exactly this public key.
    pub fn signing_as(mut self, id: &str) -> Self {
        self.id = id.to_string();
        self
    }
}

impl Signer for SoftwareKey {
    fn id(&self) -> &str {
        &self.id
    }
    fn alg(&self) -> SigAlg {
        SigAlg::MlDsa65
    }
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut sig = vec![0u8; ML_DSA_65_SIGNATURE_LEN];
        let n = self.kp.sign(msg, &mut sig).map_err(|_| KeyError::Sign)?;
        sig.truncate(n);
        Ok(sig)
    }
}

/// Make a new software key for member `id`: the primary file and the USB backup, both 0600 and outside
/// any git work tree; neither may already exist. Returns the key (for its public key).
pub fn keygen(id: &str, primary: &Path, backup: &Path) -> Result<SoftwareKey, KeyError> {
    for p in [primary, backup] {
        refuse_git_tree(p)?;
        if std::fs::symlink_metadata(p).is_ok() {
            return Err(KeyError::Exists(p.display().to_string()));
        }
    }
    if same_place(primary, backup) {
        return Err(KeyError::BadFile(
            backup.display().to_string(),
            "the backup must be a different file (the USB stick)".into(),
        ));
    }
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    aws_lc_rs::rand::fill(seed.as_mut()).map_err(|_| KeyError::Rng)?;
    let key = SoftwareKey::from_seed(id, &seed)?;
    let mut file = KeyFile {
        v: 1,
        id: id.to_string(),
        alg: SigAlg::MlDsa65,
        seed: B64u::encode(seed.as_ref()),
        public_key: B64u::encode(key.public_key()),
    };
    let bytes = Zeroizing::new(serde_json::to_vec_pretty(&file).expect("key file serializes"));
    file.seed.0.zeroize();
    let mut written: Vec<&Path> = Vec::new();
    let result = (|| {
        for p in [primary, backup] {
            write_secret(p, &bytes)?;
            written.push(p);
            // Read back: a copy that cannot be loaded is no copy. The primary must also be
            // private; a FAT/exFAT USB stick cannot hold 0600, so the backup is checked for
            // content only.
            let again = if p == primary {
                SoftwareKey::load(p)?
            } else {
                SoftwareKey::parse_file(p)?
            };
            if again.public_key() != key.public_key() {
                return Err(KeyError::BadFile(
                    p.display().to_string(),
                    "read-back mismatch".into(),
                ));
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        // Leave no half-made key behind.
        for p in written {
            let _ = std::fs::remove_file(p);
        }
        return Err(e);
    }
    Ok(key)
}

/// Both paths name the same file (same directory after resolving links, same name).
fn same_place(a: &Path, b: &Path) -> bool {
    let dir = |p: &Path| {
        let parent = match p.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        std::fs::canonicalize(parent).ok()
    };
    a.file_name() == b.file_name() && dir(a).is_some() && dir(a) == dir(b)
}

fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), KeyError> {
    let shown = path.display().to_string();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| KeyError::Io(shown.clone(), e))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| KeyError::Io(shown, e))
}

#[cfg(unix)]
fn refuse_open_permissions(path: &Path) -> Result<(), KeyError> {
    use std::os::unix::fs::PermissionsExt;
    let shown = path.display().to_string();
    let mode = std::fs::metadata(path)
        .map_err(|e| KeyError::Io(shown.clone(), e))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(KeyError::TooOpen(shown));
    }
    Ok(())
}

#[cfg(not(unix))]
fn refuse_open_permissions(_: &Path) -> Result<(), KeyError> {
    Ok(())
}

/// Refuse any path whose directory, or one of its parents, holds a `.git` entry.
pub fn refuse_git_tree(path: &Path) -> Result<(), KeyError> {
    let shown = path.display().to_string();
    // An existing file is resolved itself (a symlink into a repo is caught); a new one by its
    // directory. Best effort: a repo whose .git lives elsewhere (GIT_DIR, bare dotfile repos) or a
    // hard link is not detectable from the path.
    let resolved = match std::fs::canonicalize(path) {
        Ok(p) => p,
        Err(_) => {
            let parent = match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => PathBuf::from("."),
            };
            std::fs::canonicalize(&parent)
                .map_err(|e| KeyError::Io(parent.display().to_string(), e))?
        }
    };
    let dir = resolved;
    for d in dir.ancestors() {
        if d.join(".git").exists() {
            return Err(KeyError::InGitTree(shown, d.display().to_string()));
        }
    }
    Ok(())
}

/// A signer process (§7; L4 leaves the device open). `program args…` gets the signing bytes on
/// stdin and must print one base64url signature on stdout and exit 0.
#[derive(Debug, Clone)]
pub struct ExternalSigner {
    pub id: String,
    pub alg: SigAlg,
    pub public_key: Vec<u8>,
    pub program: PathBuf,
    pub args: Vec<String>,
    /// How long the device may take (a hardware key waits for a touch).
    pub timeout: std::time::Duration,
}

/// Default time an external signer may take.
pub const EXTERNAL_SIGNER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

impl Signer for ExternalSigner {
    fn id(&self) -> &str {
        &self.id
    }
    fn alg(&self) -> SigAlg {
        self.alg
    }
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        let fail = |why: String| KeyError::External {
            id: self.id.clone(),
            why,
        };
        let mut child = Command::new(&self.program)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| fail(format!("cannot start {}: {e}", self.program.display())))?;
        // Write and read on their own threads, so a device that never reads or never exits
        // cannot block the tool past the deadline.
        let mut stdin = child.stdin.take().expect("piped");
        let input = msg.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&input));
        let stdout = child.stdout.take().expect("piped");
        let reader = std::thread::spawn(move || {
            let mut out = Vec::new();
            let r = stdout.take(MAX_SIGNER_OUTPUT + 1).read_to_end(&mut out);
            r.map(|_| out)
        });
        let deadline = std::time::Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait().map_err(|e| fail(e.to_string()))? {
                Some(s) => break s,
                None if std::time::Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(fail(format!(
                        "no answer within {} s; stopped",
                        self.timeout.as_secs()
                    )));
                }
                None => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        };
        let wrote = writer
            .join()
            .map_err(|_| fail("writer thread failed".into()))?;
        let out = reader
            .join()
            .map_err(|_| fail("reader thread failed".into()))?
            .map_err(|e| fail(format!("reading its output: {e}")))?;
        if !status.success() {
            return Err(fail(format!("exited with {status}")));
        }
        if let Err(e) = wrote {
            return Err(fail(format!("did not take the signing bytes: {e}")));
        }
        if out.len() as u64 > MAX_SIGNER_OUTPUT {
            return Err(fail("output too long".into()));
        }
        let out = String::from_utf8(out).map_err(|_| fail("output is not text".into()))?;
        let line = out.trim();
        if line.is_empty() || line.lines().count() != 1 {
            return Err(fail(
                "expected exactly one line (a base64url signature)".into(),
            ));
        }
        B64u(line.to_string())
            .decode()
            .map_err(|_| fail("output is not base64url".into()))
    }
}

/// Sign `msg` with `signer` and verify the result under the member's own public key and algorithm.
pub fn sign_checked(
    signer: &dyn Signer,
    member_alg: SigAlg,
    member_key: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>, KeyError> {
    let sig = signer.sign(msg)?;
    if !pb_releaselog::sig::verify(member_alg, member_key, msg, &sig) {
        return Err(KeyError::BadSignature(signer.id().to_string()));
    }
    Ok(sig)
}
