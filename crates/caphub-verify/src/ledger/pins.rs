//! Ledger root-key pins built into this release: `LedgerRootKeyPin` from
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
/// `--env` refuses to run rather than trusting a path (
/// signing-box `release/ledger-root-key.<env>.json`).
pub fn built_in(env: LedgerEnv) -> Option<&'static str> {
    match env {
        LedgerEnv::Prod | LedgerEnv::Dev => None,
    }
}

/// Parses a `ledger-root-key.<env>.json` file (l.538): the canonical bytes of
/// `LedgerRootKeyPin` followed by exactly one `\n`. Strips exactly one `\n`, parses the rest
/// (`from_slice_checked`: no big integers, floats or duplicate keys) and requires it to equal the
/// pin's canonical bytes. Refuses a missing newline, a second newline, CRLF, extra spaces and
/// reordered keys, each with the reason.
pub fn parse_pin_file(bytes: &[u8]) -> Result<pb_formats::ledger::LedgerRootKeyPin, String> {
    const RULE: &str = "a pin file is the canonical LedgerRootKeyPin bytes plus exactly one \\n";
    let body = bytes
        .strip_suffix(b"\n")
        .ok_or_else(|| format!("no trailing newline: {RULE}"))?;
    if body.ends_with(b"\n") {
        return Err(format!("more than one trailing newline: {RULE}"));
    }
    if body.ends_with(b"\r") {
        return Err(format!("CRLF line ending: {RULE}"));
    }
    let pin: pb_formats::ledger::LedgerRootKeyPin = pb_formats::canonical::from_slice_checked(body)
        .map_err(|e| format!("not a LedgerRootKeyPin: {e}"))?;
    let canon = pb_formats::canonical::canonical_bytes(&pin)
        .map_err(|e| format!("the pin does not canonicalise: {e}"))?;
    if canon != body {
        return Err(format!(
            "not the canonical bytes (whitespace, key order or escaping differ): {RULE}"
        ));
    }
    Ok(pin)
}

#[cfg(test)]
mod tests {
    use super::parse_pin_file;

    /// The committed pins (signing-box release/ledger-root-key.<env>.json, dev 5befcb97…, staging
    /// 68c793e7…) are accepted byte-for-byte; every other form of the same pin is refused.
    #[test]
    fn formats_l538_pin_file_is_canonical_plus_one_newline() {
        use sha2::Digest;
        let dev = include_bytes!("../../tests/vectors/ledger-pins/ledger-root-key.dev.json");
        let staging =
            include_bytes!("../../tests/vectors/ledger-pins/ledger-root-key.staging.json");
        let sha = |b: &[u8]| hex::encode(sha2::Sha256::digest(b));
        assert!(sha(dev).starts_with("5befcb97"), "{}", sha(dev));
        assert!(sha(staging).starts_with("68c793e7"), "{}", sha(staging));
        for good in [&dev[..], &staging[..]] {
            parse_pin_file(good).unwrap();
            let body = &good[..good.len() - 1];
            let with = |s: &[u8]| [body, s].concat();
            let cases: Vec<(&str, Vec<u8>)> = vec![
                ("no trailing newline", body.to_vec()),
                ("more than one trailing newline", with(b"\n\n")),
                ("CRLF", with(b"\r\n")),
                ("not the canonical bytes", {
                    let s = std::str::from_utf8(body).unwrap().replacen(':', ": ", 1);
                    [s.as_bytes(), b"\n"].concat()
                }),
                ("not the canonical bytes", {
                    // The same object with its top-level keys reversed.
                    let v: serde_json::Map<String, serde_json::Value> =
                        serde_json::from_slice(body).unwrap();
                    let mut parts: Vec<String> = v
                        .iter()
                        .map(|(k, x)| format!("{}:{}", serde_json::to_string(k).unwrap(), x))
                        .collect();
                    parts.reverse();
                    format!("{{{}}}\n", parts.join(",")).into_bytes()
                }),
            ];
            for (why, b) in cases {
                let e = parse_pin_file(&b).unwrap_err();
                assert!(e.contains(why), "{why}: {e}");
            }
        }
    }
}
