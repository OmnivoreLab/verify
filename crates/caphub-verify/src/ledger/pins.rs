//! Ledger root-key pins built into this release (FORMATS §49.6): `LedgerRootKeyPin` from
//! `signing-box/release/ledger-root-key.<env>.json`, read at the release tag and compiled in, so a
//! party that controls where users fetch files cannot substitute its own key. A pin read from a
//! file at run time is an override and is always reported as a gap.

/// The environments a pin may be built in for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum LedgerEnv {
    Prod,
    Dev,
}

impl LedgerEnv {
    pub fn name(self) -> &'static str {
        match self {
            LedgerEnv::Prod => "prod",
            LedgerEnv::Dev => "dev",
        }
    }
}

/// The built-in pin for `env`, as the release file's JSON: None for every env here. Without one,
/// `--env` refuses to run rather than trusting a path (FORMATS §49.6,
/// signing-box `release/ledger-root-key.<env>.json`).
pub fn built_in(env: LedgerEnv) -> Option<&'static str> {
    match env {
        LedgerEnv::Prod | LedgerEnv::Dev => None,
    }
}
