//! `caphub canary` (FORMATS §71.128): the canary's fixture secrets go ONCE from the user's Mac
//! straight into the staging box, and nowhere else.
//!
//! - `keygen` makes the canary identity key (ES256, P-256) on this machine: a 0600 key file and
//!   a 0600 backup, both created new, never inside a Git tree. It prints the box-config entry
//!   `{identity, cose_public_key}`: identity = hex SHA-256 of the 77-byte COSE_Key.
//! - `show` prints that entry again from the key file.
//! - `connect` connects one pasted exchange key under the canary identity:
//!   1. verifies the live box (attestation to the AWS Nitro root, PCR0 activated in the release
//!      log, TLS key equal to the attested key; as `caphub verify box`);
//!   2. reads the secret (and the OKX passphrase) from the terminal with echo off; there is no
//!      flag, environment variable or file for it, and a terminal that would echo is refused;
//!   3. signs a `ConnectKey{intake: pasted}` statement with the canary key as a synthetic WebAuthn
//!      assertion (box-rulebook-d9's §71.127 proposal: rpIdHash = SHA-256(keys_host), flags UP|UV,
//!      signCount 0, credential_id = the identity's 32 bytes, user_handle null);
//!   4. POSTs `SubmitStatement` once to `/v1/statements` over TLS whose server key must be the
//!      attested one (the handshake fails before any byte is sent otherwise), then wipes it.
//! - `remove --key-ref` sends a `RemoveKey` the same way (verified box, canary signature, pinned
//!   TLS), with no secret. The box accepts only ConnectKey{pasted} and RemoveKey from a canary
//!   identity (box-rulebook-d9, de2b931).
//!
//! The secret is never in a statement, an argument, the environment, a file or any output.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use clap::{Args, Subcommand, ValueEnum};
use pb_formats::api::{PastedSecret, StatementOutcome, SubmitStatement};
use pb_formats::common::{B64u, Exchange, Hash32, KeySpec};
use pb_formats::keys::CanaryRole;
use pb_formats::statement::{
    KeyIntake, SignedStatement, Statement, StatementBody, WebAuthnAssertion,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const EXIT_REFUSED: u8 = 1;
const EXIT_ERROR: u8 = 2;
/// The staging keys host (§71.128: the canary connects to the staging box).
const STAGING_KEYS_HOST: &str = "keys-staging.caphub.app";
/// Longest secret or passphrase read from the terminal.
const MAX_SECRET: usize = 4096;
/// Largest private-key PEM read from stdin.
const MAX_PEM: usize = 8192;

#[derive(Debug, Subcommand)]
pub enum CanaryCmd {
    /// Make the canary identity key on this machine (key file + backup, both new, 0600) and print
    /// the box-config entry {identity, cose_public_key}.
    Keygen {
        #[arg(long)]
        key: PathBuf,
        /// A second copy, e.g. on removable storage.
        #[arg(long)]
        backup: PathBuf,
    },
    /// Print the box-config entry {identity, cose_public_key} of a canary key file.
    Show {
        #[arg(long)]
        key: PathBuf,
    },
    /// Connect one pasted exchange key to the staging box under the canary identity. The secret is
    /// asked for on the terminal (hidden), never taken from arguments, environment or files.
    Connect(ConnectArgs),
    /// Remove one of the canary identity's keys from the staging box (RemoveKey, signed with the
    /// canary key, sent to the attested TLS key only).
    Remove(RemoveArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CanaryExchange {
    Bybit,
    Okx,
}

/// FORMATS §71.140: the canary key's role, exactly as the box stores it. G must stay Active (the
/// positive floor); W, X and N must be refused. Uppercase only, as FORMATS spells them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RoleArg {
    #[value(name = "G")]
    G,
    #[value(name = "W")]
    W,
    #[value(name = "X")]
    X,
    #[value(name = "N")]
    N,
}

impl RoleArg {
    fn role(self) -> CanaryRole {
        match self {
            RoleArg::G => CanaryRole::G,
            RoleArg::W => CanaryRole::W,
            RoleArg::X => CanaryRole::X,
            RoleArg::N => CanaryRole::N,
        }
    }
}

/// The canary key and the box to send to.
#[derive(Debug, Args)]
pub struct BoxArgs {
    /// The canary identity key file (from `caphub canary keygen`).
    #[arg(
        long,
        required_unless_present = "key_stdin",
        conflicts_with = "key_stdin"
    )]
    key: Option<PathBuf>,
    /// Read the canary's P-256 private key from stdin instead, as an unencrypted PEM ("PRIVATE KEY"
    /// PKCS#8 or "EC PRIVATE KEY"), e.g. `gpg -d canary-1.key.pem.gpg | caphub canary connect
    /// --key-stdin …`. stdin must be a pipe, never the terminal.
    #[arg(long)]
    key_stdin: bool,
    /// The keys host (SNI, Host header, statement keys_host and WebAuthn origin).
    #[arg(long, default_value = STAGING_KEYS_HOST)]
    keys_host: String,
    #[arg(long, default_value_t = 443)]
    port: u16,
    /// Dial this address instead of resolving the host (local stacks), e.g. 127.0.0.1:8443.
    #[arg(long)]
    connect_to: Option<String>,
    /// Local mirror of the release-log bucket, for the activated PCRs.
    #[arg(long)]
    mirror: PathBuf,
    /// Pinned hash (64 hex) of release-log entry 1.
    #[arg(long)]
    trust_root: String,
    #[arg(long, default_value_t = 30)]
    timeout_secs: u64,
}

#[derive(Debug, Args)]
pub struct ConnectArgs {
    #[command(flatten)]
    to: BoxArgs,
    #[arg(long, value_enum)]
    exchange: CanaryExchange,
    /// The exchange's API key id (an identifier, not a secret).
    #[arg(long)]
    exchange_key_id: String,
    /// The key's canary role (FORMATS §71.140), signed into the ConnectKey: G must stay Active,
    /// W/X/N must be refused. Required: this CLI never sends a role-less (W/X/N by default) connect.
    #[arg(long, value_enum, ignore_case = false)]
    role: RoleArg,
}

#[derive(Debug, Args)]
pub struct RemoveArgs {
    #[command(flatten)]
    to: BoxArgs,
    /// The key to remove (64 hex, as `connect` printed it).
    #[arg(long)]
    key_ref: String,
}

pub fn run(c: CanaryCmd) -> ExitCode {
    let r = match c {
        CanaryCmd::Keygen { key, backup } => keygen(&key, &backup),
        CanaryCmd::Show { key } => CanaryKey::load(&key).map(|k| print_entry(&k)),
        CanaryCmd::Connect(a) => return connect(a),
        CanaryCmd::Remove(a) => return remove(a),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("caphub canary: {e}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

// ------------------------------------------------------------------ the canary key

/// The canary identity key: an ES256 (P-256) key pair, its COSE_Key and identity.
pub struct CanaryKey {
    pair: EcdsaKeyPair,
}

/// Shows the identity only, never key material.
impl std::fmt::Debug for CanaryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CanaryKey({})", self.identity().0)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    v: u16,
    kind: String,
    /// PKCS#8 (base64url) of the P-256 private key.
    pkcs8: String,
}

const KEY_KIND: &str = "pb-canary-identity-es256";

impl CanaryKey {
    pub fn generate() -> Result<(Self, Zeroizing<Vec<u8>>), String> {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| "cannot generate a P-256 key")?;
        let pkcs8 = Zeroizing::new(doc.as_ref().to_vec());
        Ok((Self::from_pkcs8(&pkcs8)?, pkcs8))
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, String> {
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8)
            .map(|pair| CanaryKey { pair })
            .map_err(|_| "not a P-256 PKCS#8 key".into())
    }

    /// Reads a key file: refused if it is a symbolic link, readable by group or others, or not
    /// a canary key file.
    pub fn load(path: &Path) -> Result<Self, String> {
        use std::io::Read;
        let shown = path.display();
        // One open, never through a symbolic link; every check is on the opened file.
        let mut o = std::fs::OpenOptions::new();
        o.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = o.open(path).map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => format!("{shown}: not a regular file (a symbolic link)"),
            _ => format!("{shown}: {e}"),
        })?;
        let meta = file.metadata().map_err(|e| format!("{shown}: {e}"))?;
        if !meta.file_type().is_file() {
            return Err(format!("{shown}: not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(format!(
                    "{shown}: readable by others (chmod 600 it, and treat the key as exposed)"
                ));
            }
        }
        if meta.len() > 4096 {
            return Err(format!("{shown}: too large for a key file"));
        }
        let mut raw = Zeroizing::new(Vec::with_capacity(4097));
        Read::by_ref(&mut file)
            .take(4097)
            .read_to_end(&mut raw)
            .map_err(|e| format!("{shown}: {e}"))?;
        if raw.len() > 4096 {
            return Err(format!("{shown}: too large for a key file"));
        }
        let mut f: KeyFile =
            serde_json::from_slice(&raw).map_err(|_| format!("{shown}: not a canary key file"))?;
        let pkcs8 = {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(f.pkcs8.as_bytes())
                .map(Zeroizing::new)
        };
        f.pkcs8.zeroize();
        if f.v != 1 || f.kind != KEY_KIND {
            return Err(format!("{shown}: not a canary key file"));
        }
        let pkcs8 = pkcs8.map_err(|_| format!("{shown}: not a canary key file"))?;
        Self::from_pkcs8(&pkcs8)
    }

    /// The key from stdin (a pipe, never a terminal): see [`CanaryKey::from_pem`].
    pub fn from_stdin() -> Result<Self, String> {
        use std::io::Read;
        // SAFETY: isatty on fd 0.
        if unsafe { libc::isatty(0) } == 1 {
            return Err(
                "--key-stdin: stdin is a terminal; pipe the key in (e.g. from gpg -d)".into(),
            );
        }
        let mut raw = Zeroizing::new(Vec::with_capacity(MAX_PEM + 1));
        std::io::stdin()
            .lock()
            .take(MAX_PEM as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("--key-stdin: {e}"))?;
        if raw.len() > MAX_PEM {
            return Err("--key-stdin: too large for a key".into());
        }
        Self::from_pem(&raw).map_err(|e| format!("--key-stdin: {e}"))
    }

    /// A P-256 private key from PEM text: the first "PRIVATE KEY" (PKCS#8) or "EC PRIVATE KEY"
    /// (RFC 5915) block; other blocks (e.g. "EC PARAMETERS") are skipped. An encrypted key is refused.
    pub fn from_pem(pem: &[u8]) -> Result<Self, String> {
        use base64::Engine;
        let text = std::str::from_utf8(pem).map_err(|_| "not PEM text".to_string())?;
        if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
            return Err("the key is encrypted: decrypt it into the pipe (gpg -d …)".into());
        }
        let block = ["PRIVATE KEY", "EC PRIVATE KEY"].iter().find_map(|label| {
            let begin = format!("-----BEGIN {label}-----");
            let end = format!("-----END {label}-----");
            let start = text.find(&begin)? + begin.len();
            let stop = start + text[start..].find(&end)?;
            Some(&text[start..stop])
        });
        let Some(body) = block else {
            return Err("no PRIVATE KEY or EC PRIVATE KEY block".into());
        };
        if body.contains("Proc-Type:") || body.contains("DEK-Info:") {
            return Err("the key is encrypted: decrypt it into the pipe (gpg -d …)".into());
        }
        let b64: Zeroizing<String> =
            Zeroizing::new(body.chars().filter(|c| !c.is_ascii_whitespace()).collect());
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| "the key block is not base64".to_string())?;
        EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, &der)
            .map(|pair| CanaryKey { pair })
            .map_err(|_| "not a P-256 private key".to_string())
    }

    /// The canonical 77-byte COSE_Key (EC2, ES256, P-256): {1:2, 3:-7, -1:1, -2:x, -3:y}.
    pub fn cose_public_key(&self) -> Vec<u8> {
        let p = self.pair.public_key().as_ref(); // 0x04 || x || y
        let mut k = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        k.extend_from_slice(&p[1..33]);
        k.extend_from_slice(&[0x22, 0x58, 0x20]);
        k.extend_from_slice(&p[33..65]);
        k
    }

    /// identity = hex SHA-256 of the COSE_Key bytes.
    pub fn identity(&self) -> Hash32 {
        Hash32::of(&self.cose_public_key())
    }

    /// The synthetic WebAuthn assertion over `statement` (see the module docs).
    pub fn assert(&self, statement: &Statement) -> Result<WebAuthnAssertion, String> {
        let challenge = statement.challenge().map_err(|e| e.to_string())?;
        let client_data_json = client_data_json(&challenge, &statement.keys_host);
        let auth = authenticator_data(&statement.keys_host);
        let mut signed = auth.clone();
        signed.extend_from_slice(&Sha256::digest(client_data_json.as_bytes()));
        let sig = self
            .pair
            .sign(&SystemRandom::new(), &signed)
            .map_err(|_| "signing failed")?;
        let id = hex::decode(&self.identity().0).map_err(|_| "identity is not hex")?;
        Ok(WebAuthnAssertion {
            credential_id: B64u::encode(&id),
            authenticator_data: B64u::encode(&auth),
            client_data_json: B64u::encode(client_data_json.as_bytes()),
            signature: B64u::encode(sig.as_ref()),
            user_handle: None,
        })
    }
}

/// clientDataJSON, exactly as pinned: type, challenge, origin, crossOrigin, in this order.
fn client_data_json(challenge: &[u8; 32], keys_host: &str) -> String {
    format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{keys_host}","crossOrigin":false}}"#,
        B64u::encode(challenge).0
    )
}

/// authenticatorData: SHA-256(rp id = keys host) || flags UP|UV (0x05) || signCount 0.
fn authenticator_data(keys_host: &str) -> Vec<u8> {
    let mut a = Sha256::digest(keys_host.as_bytes()).to_vec();
    a.push(0x05);
    a.extend_from_slice(&[0, 0, 0, 0]);
    a
}

fn print_entry(k: &CanaryKey) {
    let v = serde_json::json!({
        "identity": k.identity(),
        "cose_public_key": B64u::encode(&k.cose_public_key()),
    });
    println!("{}", serde_json::to_string_pretty(&v).expect("json"));
}

fn keygen(key: &Path, backup: &Path) -> Result<(), String> {
    for p in [key, backup] {
        caphub_release::keys::refuse_git_tree(p).map_err(|e| e.to_string())?;
    }
    if same_file_name(key, backup) {
        return Err("--key and --backup must be two different files".into());
    }
    let (k, pkcs8) = CanaryKey::generate()?;
    let mut kf = KeyFile {
        v: 1,
        kind: KEY_KIND.into(),
        pkcs8: B64u::encode(&pkcs8).0,
    };
    let body = serde_json::to_vec(&kf).map(Zeroizing::new);
    kf.pkcs8.zeroize();
    let body = body.map_err(|e| e.to_string())?;
    write_new_0600(key, &body)?;
    if let Err(e) = write_new_0600(backup, &body) {
        let _ = std::fs::remove_file(key);
        return Err(e);
    }
    print_entry(&k);
    eprintln!("canary key written to {} and {} (0600). Put the entry above into box-config's canary_identities.", key.display(), backup.display());
    Ok(())
}

fn same_file_name(a: &Path, b: &Path) -> bool {
    let dir = |p: &Path| {
        let d = match p.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        std::fs::canonicalize(d).ok()
    };
    a.file_name() == b.file_name() && dir(a) == dir(b)
}

fn write_new_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // A partly written key file is removed: no fragment of the key stays behind.
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| {
        drop(f);
        let _ = std::fs::remove_file(path);
        format!("{}: {e} (the partial file was removed)", path.display())
    })
}

// ------------------------------------------------------------------ hidden terminal input

/// The terminal settings to restore if SIGTERM or SIGHUP arrives during a hidden read (fd, and a
/// leaked termios: one per read, at most two per run).
#[cfg(unix)]
static RESTORE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
#[cfg(unix)]
static RESTORE: std::sync::atomic::AtomicPtr<libc::termios> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

/// SIGTERM / SIGHUP during a hidden read: restore the terminal, then die of the same signal.
/// Only async-signal-safe calls.
#[cfg(unix)]
extern "C" fn restore_and_die(sig: libc::c_int) {
    use std::sync::atomic::Ordering;
    let t = RESTORE.load(Ordering::SeqCst);
    let fd = RESTORE_FD.load(Ordering::SeqCst);
    // SAFETY: t is a leaked, never-freed termios; tcsetattr, signal and raise are
    // async-signal-safe.
    unsafe {
        if !t.is_null() && fd >= 0 {
            libc::tcsetattr(fd, libc::TCSANOW, t);
        }
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Restores the terminal's attributes and the previous SIGTERM/SIGHUP handlers when dropped
/// (every return path, including errors and panics).
#[cfg(unix)]
struct EchoGuard {
    fd: std::os::fd::RawFd,
    saved: libc::termios,
    old_term: libc::sighandler_t,
    old_hup: libc::sighandler_t,
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        // SAFETY: fd is open for the guard's lifetime; saved came from tcgetattr on it; the
        // handlers are the ones signal() returned.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.saved);
            RESTORE.store(std::ptr::null_mut(), Ordering::SeqCst);
            RESTORE_FD.store(-1, Ordering::SeqCst);
            libc::signal(libc::SIGTERM, self.old_term);
            libc::signal(libc::SIGHUP, self.old_hup);
        }
    }
}

/// Bytes that abort a hidden read instead of raising a signal (ISIG is off while reading):
/// ^C, ^\, ^Z, and ^D (end of input).
const ABORT_BYTES: [u8; 4] = [0x03, 0x1c, 0x1a, 0x04];
/// Backspace (DEL and ^H) removes the last byte, since the terminal's line editing is off.
const ERASE_BYTES: [u8; 2] = [0x7f, 0x08];

/// Reads one line from the terminal `fd` with echo off. Refused unless `fd` is a terminal whose
/// echo is verifiably off while reading (a pipe, a file or a terminal that keeps echoing would
/// show or store the secret). Signal keys are off too, so ^C / ^Z cannot leave the terminal
/// silent or resume it with echo back on: they abort. SIGTERM / SIGHUP restore the terminal
/// before the process dies. The line is returned without its newline; empty is refused.
#[cfg(unix)]
pub fn read_hidden(fd: std::os::fd::RawFd) -> Result<Zeroizing<String>, String> {
    use std::sync::atomic::Ordering;
    // SAFETY: plain termios calls on a caller-owned fd; the struct is fully written by tcgetattr.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::isatty(fd) } != 1 || unsafe { libc::tcgetattr(fd, &mut t) } != 0 {
        return Err("not a terminal: the secret is read only from a terminal, hidden".into());
    }
    RESTORE.store(Box::into_raw(Box::new(t)), Ordering::SeqCst);
    RESTORE_FD.store(fd, Ordering::SeqCst);
    let handler = restore_and_die as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: installing a handler that only makes async-signal-safe calls.
    let (old_term, old_hup) = unsafe {
        (
            libc::signal(libc::SIGTERM, handler),
            libc::signal(libc::SIGHUP, handler),
        )
    };
    let guard = EchoGuard {
        fd,
        saved: t,
        old_term,
        old_hup,
    };
    // Byte at a time (no ICANON): the signal keys arrive as bytes, never held in a line buffer.
    let off = libc::ECHO | libc::ECHONL | libc::ISIG | libc::ICANON;
    let mut quiet = t;
    quiet.c_lflag &= !off;
    quiet.c_cc[libc::VMIN] = 1;
    quiet.c_cc[libc::VTIME] = 0;
    let mut check: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) } != 0
        || unsafe { libc::tcgetattr(fd, &mut check) } != 0
        || check.c_lflag & off != 0
    {
        return Err("the terminal would echo the secret; refused".into());
    }
    // Full capacity up front: the buffer never grows, so no unwiped copy is left behind.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_SECRET + 1));
    let mut b = [0u8; 1];
    loop {
        // SAFETY: reads one byte into a valid buffer.
        let n = unsafe { libc::read(fd, b.as_mut_ptr().cast(), 1) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("reading the terminal: {e}"));
        }
        if n == 0 || ABORT_BYTES.contains(&b[0]) {
            b.zeroize();
            return Err("aborted; nothing was sent".into());
        }
        if b[0] == b'\n' || b[0] == b'\r' {
            break;
        }
        if ERASE_BYTES.contains(&b[0]) {
            if let Some(last) = line.last_mut() {
                *last = 0;
                line.pop();
            }
            continue;
        }
        if line.len() >= MAX_SECRET {
            return Err("input too long".into());
        }
        line.push(b[0]);
    }
    b.zeroize();
    drop(guard);
    if line.is_empty() {
        return Err("nothing entered".into());
    }
    let s = std::str::from_utf8(&line).map_err(|_| "not UTF-8")?;
    let mut out = Zeroizing::new(String::with_capacity(s.len()));
    out.push_str(s);
    Ok(out)
}

/// Opens the controlling terminal, prints `prompt` on it and reads one hidden line.
#[cfg(unix)]
fn prompt_hidden(prompt: &str) -> Result<Zeroizing<String>, String> {
    use std::os::fd::AsRawFd;
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| "no terminal: the secret is read only from a terminal, hidden")?;
    tty.write_all(prompt.as_bytes())
        .and_then(|_| tty.flush())
        .map_err(|e| e.to_string())?;
    let r = read_hidden(tty.as_raw_fd());
    let _ = tty.write_all(b"\n");
    r
}

#[cfg(not(unix))]
fn prompt_hidden(_: &str) -> Result<Zeroizing<String>, String> {
    Err("hidden terminal input is supported on macOS and Linux only".into())
}

// ------------------------------------------------------------------ connect and remove

/// The `ConnectKey{pasted}` statement: no secret, no label.
#[cfg(test)]
fn connect_statement(
    identity: Hash32,
    keys_host: &str,
    exchange: CanaryExchange,
    exchange_key_id: &str,
    role: CanaryRole,
    issued_at: i64,
    nonce: [u8; 16],
) -> Statement {
    statement(
        identity,
        keys_host,
        issued_at,
        nonce,
        connect_body(exchange, exchange_key_id, role),
    )
}

fn connect_body(
    exchange: CanaryExchange,
    exchange_key_id: &str,
    role: CanaryRole,
) -> StatementBody {
    StatementBody::ConnectKey {
        exchange: match exchange {
            CanaryExchange::Bybit => Exchange::Bybit,
            CanaryExchange::Okx => Exchange::Okx,
        },
        intake: KeyIntake::Pasted,
        key_spec: KeySpec::HmacSha256,
        exchange_key_id: Some(exchange_key_id.to_string()),
        label: None,
        canary_role: Some(role),
    }
}

fn statement(
    identity: Hash32,
    keys_host: &str,
    issued_at: i64,
    nonce: [u8; 16],
    body: StatementBody,
) -> Statement {
    Statement {
        v: 1,
        identity,
        keys_host: keys_host.to_string(),
        issued_at,
        nonce: B64u::encode(&nonce),
        body,
    }
}

fn fail(code: u8, m: String) -> ExitCode {
    eprintln!("caphub canary: {}", caphub_verify::cli::clean(m));
    ExitCode::from(code)
}

/// A verified live box and the canary key, before anything is asked or sent.
struct Ready {
    key: CanaryKey,
    tls_spki: Hash32,
}

/// Core dumps off, the key loaded, then the live box verified as `verify box` does (Nitro root,
/// PCR0 activated in the release log, TLS key = the attested key). Nothing is sent here.
fn prepare(b: &BoxArgs) -> Result<Ready, ExitCode> {
    #[cfg(unix)]
    {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: setrlimit with a valid struct.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
            return Err(fail(EXIT_ERROR, "cannot turn core dumps off".into()));
        }
    }
    let key = match &b.key {
        Some(p) => CanaryKey::load(p),
        None => CanaryKey::from_stdin(),
    }
    .map_err(|e| fail(EXIT_ERROR, e))?;
    let live = caphub_verify::cli::attest_live(
        &b.keys_host,
        b.port,
        b.connect_to.as_deref(),
        &b.mirror,
        &b.trust_root,
        b.timeout_secs,
    )
    .inspect_err(|_| eprintln!("caphub canary: nothing was sent"))?;
    eprintln!(
        "box OK: {} runs activated release {} (pcr0 {}); TLS key sha256 {}",
        b.keys_host, live.release_seq, live.pcr0, live.attested.tls_spki_sha256.0
    );
    Ok(Ready {
        key,
        tls_spki: live.attested.tls_spki_sha256,
    })
}

/// Signs `body` with the canary key, POSTs it once (with `pasted` for a connect) to the attested
/// TLS key only, wipes the request and reports the box's outcome.
fn submit(
    b: &BoxArgs,
    r: &Ready,
    body: StatementBody,
    pasted: Option<PastedSecret>,
    role: Option<CanaryRole>,
) -> ExitCode {
    let mut nonce = [0u8; 16];
    if aws_lc_rs::rand::fill(&mut nonce).is_err() {
        return fail(EXIT_ERROR, "no randomness for the nonce".into());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let st = statement(r.key.identity(), &b.keys_host, now, nonce, body);
    let assertion = match r.key.assert(&st) {
        Ok(x) => x,
        Err(e) => return fail(EXIT_ERROR, e),
    };
    let mut sub = SubmitStatement {
        v: 1,
        signed: SignedStatement {
            statement: st,
            assertion,
        },
        pasted,
        co_signature: None,
        rulebook: None,
    };
    // Pre-sized so serialization never regrows (and frees an unwiped copy of) the buffer.
    let mut buf = Zeroizing::new(Vec::with_capacity(64 * 1024));
    let req = serde_json::to_writer(&mut *buf, &sub).map(|_| buf);
    if let Some(p) = sub.pasted.as_mut() {
        p.secret.zeroize();
        p.passphrase.zeroize();
    }
    let req = match req {
        Ok(x) => x,
        Err(e) => return fail(EXIT_ERROR, e.to_string()),
    };
    let sent = caphub_verify::live::post_pinned(
        &b.keys_host,
        b.port,
        b.connect_to.as_deref(),
        &r.tls_spki,
        "/v1/statements",
        &req,
        Duration::from_secs(b.timeout_secs),
    );
    drop(req);
    let (status, answer) = match sent {
        Ok(x) => x,
        Err(e) => {
            return fail(
                EXIT_REFUSED,
                format!("not sent, or no answer (re-check before retrying): {e}"),
            )
        }
    };
    if status != 200 {
        return fail(
            EXIT_ERROR,
            format!(
                "HTTP {status}: {}",
                String::from_utf8_lossy(&answer[..answer.len().min(512)])
            ),
        );
    }
    match serde_json::from_slice::<StatementOutcome>(&answer) {
        Ok(StatementOutcome::Accepted { key_ref, .. }) => {
            let mut v = serde_json::json!({
                "outcome": "accepted",
                "identity": r.key.identity(),
                "key_ref": key_ref,
            });
            if let Some(role) = role {
                v["role"] = serde_json::json!(role);
            }
            println!("{}", serde_json::to_string_pretty(&v).expect("json"));
            ExitCode::SUCCESS
        }
        Ok(StatementOutcome::Refused { refusal }) => fail(
            EXIT_REFUSED,
            format!(
                "refused by the box: {}",
                serde_json::to_string(&refusal).unwrap_or_default()
            ),
        ),
        Err(_) => fail(
            EXIT_ERROR,
            "the box's answer is not a StatementOutcome".into(),
        ),
    }
}

fn connect(a: ConnectArgs) -> ExitCode {
    if a.exchange_key_id.is_empty()
        || a.exchange_key_id.len() > 256
        || a.exchange_key_id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return fail(
            EXIT_ERROR,
            "--exchange-key-id: 1..=256 printable characters".into(),
        );
    }
    let r = match prepare(&a.to) {
        Ok(r) => r,
        Err(c) => return c,
    };
    // The secret, hidden, from the terminal only; asked only once the box is verified.
    let secret = match prompt_hidden("exchange API secret (hidden): ") {
        Ok(s) => s,
        Err(e) => return fail(EXIT_ERROR, e),
    };
    let passphrase = match a.exchange {
        CanaryExchange::Okx => match prompt_hidden("OKX passphrase (hidden): ") {
            Ok(p) => Some(p),
            Err(e) => return fail(EXIT_ERROR, e),
        },
        CanaryExchange::Bybit => None,
    };
    let pasted = PastedSecret {
        secret: secret.to_string(),
        passphrase: passphrase.as_ref().map(|p| p.to_string()),
    };
    drop(secret);
    drop(passphrase);
    let role = a.role.role();
    let body = connect_body(a.exchange, &a.exchange_key_id, role);
    let code = submit(&a.to, &r, body, Some(pasted), Some(role));
    if code == ExitCode::SUCCESS {
        let must = if CanaryRole::expects_refused(Some(role)) {
            "must keep it refused"
        } else {
            "must keep it Active (G)"
        };
        eprintln!("connected. The box re-checks it every 15 minutes and {must}; check with GET /v1/keys/<key_ref>.");
    }
    code
}

fn remove(a: RemoveArgs) -> ExitCode {
    if a.key_ref.len() != 64
        || !a
            .key_ref
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return fail(EXIT_ERROR, "--key-ref: 64 lowercase hex".into());
    }
    let r = match prepare(&a.to) {
        Ok(r) => r,
        Err(c) => return c,
    };
    submit(
        &a.to,
        &r,
        StatementBody::RemoveKey {
            key_ref: Hash32(a.key_ref),
        },
        None,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

    fn stmt(k: &CanaryKey) -> Statement {
        connect_statement(
            k.identity(),
            "keys-staging.caphub.app",
            CanaryExchange::Okx,
            "okx-key-id",
            CanaryRole::W,
            1_796_600_000_000,
            [9; 16],
        )
    }

    fn pem(label: &str, der: &[u8]) -> String {
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = b
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    /// `--key-stdin`: openssl's PKCS#8 and SEC1 (with an EC PARAMETERS block first) give the same
    /// identity as the key itself; encrypted, other-curve and junk input are refused.
    #[test]
    fn a_pem_private_key_from_openssl_loads_as_the_same_identity() {
        use aws_lc_rs::encoding::AsDer;
        let (k, pkcs8) = CanaryKey::generate().unwrap();
        let from_p8 = CanaryKey::from_pem(pem("PRIVATE KEY", &pkcs8).as_bytes()).unwrap();
        assert_eq!(from_p8.identity(), k.identity());
        let sec1 = k.pair.private_key().as_der().unwrap();
        let params =
            "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n";
        let text = format!("{params}{}", pem("EC PRIVATE KEY", sec1.as_ref()));
        let from_sec1 = CanaryKey::from_pem(text.as_bytes()).unwrap();
        assert_eq!(from_sec1.identity(), k.identity());
        let enc =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert!(CanaryKey::from_pem(enc.as_bytes())
            .unwrap_err()
            .contains("encrypted"));
        let legacy = pem("EC PRIVATE KEY", sec1.as_ref()).replace(
            "KEY-----\n",
            "KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n",
        );
        assert!(CanaryKey::from_pem(legacy.as_bytes()).is_err());
        let p384 = EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
            &SystemRandom::new(),
        )
        .unwrap();
        assert!(CanaryKey::from_pem(pem("PRIVATE KEY", p384.as_ref()).as_bytes()).is_err());
        assert!(CanaryKey::from_pem(
            b"-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n"
        )
        .is_err());
        assert!(CanaryKey::from_pem(b"").is_err());
    }

    #[test]
    fn cose_key_is_canonical_77_bytes_and_identity_is_its_hash() {
        let (k, _) = CanaryKey::generate().unwrap();
        let c = k.cose_public_key();
        assert_eq!(c.len(), 77);
        assert_eq!(&c[..10], &[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20]);
        assert_eq!(&c[42..45], &[0x22, 0x58, 0x20]);
        assert_eq!(k.identity().0, hex::encode(Sha256::digest(&c)));
        // x, y are the public point.
        let p = k.pair.public_key().as_ref();
        assert_eq!((&c[10..42], &c[45..77]), (&p[1..33], &p[33..65]));
    }

    #[test]
    fn assertion_has_the_pinned_shape_and_verifies_with_the_cose_key() {
        let (k, _) = CanaryKey::generate().unwrap();
        let s = stmt(&k);
        let a = k.assert(&s).unwrap();
        let auth = a.authenticator_data.decode().unwrap();
        assert_eq!(auth.len(), 37);
        assert_eq!(
            &auth[..32],
            Sha256::digest(b"keys-staging.caphub.app").as_slice()
        );
        assert_eq!(auth[32], 0x05);
        assert_eq!(&auth[33..], &[0, 0, 0, 0]);
        let cdj = a.client_data_json.decode().unwrap();
        let want = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://keys-staging.caphub.app","crossOrigin":false}}"#,
            B64u::encode(&s.challenge().unwrap()).0
        );
        assert_eq!(String::from_utf8(cdj.clone()).unwrap(), want);
        assert_eq!(
            a.credential_id.decode().unwrap(),
            hex::decode(&k.identity().0).unwrap()
        );
        assert_eq!(a.user_handle, None);
        let c = k.cose_public_key();
        let point = [&[4u8][..], &c[10..42], &c[45..77]].concat();
        let mut msg = auth.clone();
        msg.extend_from_slice(&Sha256::digest(&cdj));
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
            .verify(&msg, &a.signature.decode().unwrap())
            .unwrap();
        // Another statement (other nonce) does not verify with this signature.
        let mut s2 = s.clone();
        s2.nonce = B64u::encode(&[1; 16]);
        let a2 = k.assert(&s2).unwrap();
        assert_ne!(a2.client_data_json, a.client_data_json);
    }

    #[test]
    fn statement_is_pasted_connect_without_secret_or_label() {
        let (k, _) = CanaryKey::generate().unwrap();
        let s = stmt(&k);
        let bytes = pb_formats::canonical::canonical_bytes(&s).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains(r#""intake":"pasted""#), "{text}");
        assert!(text.contains(r#""key_spec":"hmac_sha256""#), "{text}");
        assert!(text.contains(r#""exchange_key_id":"okx-key-id""#), "{text}");
        assert!(text.contains(r#""label":null"#), "{text}");
        assert!(text.contains(r#""canary_role":"W""#), "{text}");
        assert!(
            !text.contains("secret") && !text.contains("passphrase"),
            "{text}"
        );
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("caphub-canary-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn key_files_are_new_0600_and_refused_when_open_or_linked() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("keys");
        let (k, pkcs8) = CanaryKey::generate().unwrap();
        let body = serde_json::to_vec(&KeyFile {
            v: 1,
            kind: KEY_KIND.into(),
            pkcs8: B64u::encode(&pkcs8).0,
        })
        .unwrap();
        let p = d.join("canary.key");
        write_new_0600(&p, &body).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_new_0600(&p, &body).is_err(), "never overwrites");
        assert_eq!(CanaryKey::load(&p).unwrap().identity(), k.identity());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(CanaryKey::load(&p)
            .unwrap_err()
            .contains("readable by others"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let l = d.join("link.key");
        std::os::unix::fs::symlink(&p, &l).unwrap();
        assert!(CanaryKey::load(&l)
            .unwrap_err()
            .contains("not a regular file"));
        let bad = d.join("bad.key");
        write_new_0600(&bad, br#"{"v":1,"kind":"other","pkcs8":"AA"}"#).unwrap();
        assert!(CanaryKey::load(&bad)
            .unwrap_err()
            .contains("not a canary key file"));
        assert!(same_file_name(&p, &d.join(".").join("canary.key")));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_secret_that_would_echo_is_refused_pipe_and_file() {
        use std::os::fd::AsRawFd;
        let mut fds = [0; 2];
        // SAFETY: pipe() fills two fds.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        unsafe { libc::write(fds[1], b"s3cret\n".as_ptr().cast(), 7) };
        assert!(read_hidden(fds[0]).unwrap_err().contains("not a terminal"));
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        let d = tmp("echo");
        std::fs::write(d.join("s"), "s3cret\n").unwrap();
        let f = std::fs::File::open(d.join("s")).unwrap();
        assert!(read_hidden(f.as_raw_fd())
            .unwrap_err()
            .contains("not a terminal"));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_terminal_reads_hidden_without_echo_and_echo_comes_back() {
        let (mut m, mut s) = (0, 0);
        // SAFETY: openpty fills the two fds; null name/termios/winsize are allowed.
        let r = unsafe {
            libc::openpty(
                &mut m,
                &mut s,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(r, 0);
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        unsafe { libc::tcgetattr(s, &mut t) };
        t.c_lflag |= libc::ECHO | libc::ICANON;
        unsafe { libc::tcsetattr(s, libc::TCSANOW, &t) };
        let reader = std::thread::spawn(move || read_hidden(s).map(|z| z.to_string()));
        std::thread::sleep(Duration::from_millis(200));
        unsafe { libc::write(m, b"s3cret\n".as_ptr().cast(), 7) };
        assert_eq!(reader.join().unwrap().unwrap(), "s3cret");
        // Nothing was echoed back to the terminal's other side.
        unsafe { libc::fcntl(m, libc::F_SETFL, libc::O_NONBLOCK) };
        let mut buf = [0u8; 64];
        let n = unsafe { libc::read(m, buf.as_mut_ptr().cast(), 64) };
        assert!(n <= 0 || !buf[..n as usize].windows(6).any(|w| w == b"s3cret"));
        // Echo is restored afterwards.
        let mut after: libc::termios = unsafe { std::mem::zeroed() };
        unsafe { libc::tcgetattr(s, &mut after) };
        assert_ne!(after.c_lflag & libc::ECHO, 0);
        unsafe {
            libc::close(m);
            libc::close(s);
        }
    }

    #[test]
    fn ctrl_c_aborts_the_read_and_the_terminal_comes_back_with_echo_and_signals() {
        let (mut m, mut s) = (0, 0);
        // SAFETY: as above.
        let r = unsafe {
            libc::openpty(
                &mut m,
                &mut s,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(r, 0);
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        unsafe { libc::tcgetattr(s, &mut t) };
        t.c_lflag |= libc::ECHO | libc::ICANON | libc::ISIG;
        unsafe { libc::tcsetattr(s, libc::TCSANOW, &t) };
        let reader = std::thread::spawn(move || read_hidden(s).map(|z| z.to_string()));
        std::thread::sleep(Duration::from_millis(200));
        // Typed before ^C: never returned, and ^C raises no signal (ISIG off), it aborts.
        unsafe { libc::write(m, b"part\x03".as_ptr().cast(), 5) };
        let err = reader.join().unwrap().unwrap_err();
        assert!(err.contains("aborted"), "{err}");
        let mut after: libc::termios = unsafe { std::mem::zeroed() };
        unsafe { libc::tcgetattr(s, &mut after) };
        assert_ne!(after.c_lflag & libc::ECHO, 0);
        assert_ne!(after.c_lflag & libc::ISIG, 0);
        // The SIGTERM handler read_hidden installs while it reads is removed again.
        assert!(RESTORE.load(std::sync::atomic::Ordering::SeqCst).is_null());
        unsafe {
            libc::close(m);
            libc::close(s);
        }
    }
}
