//! The staging-package gate on a box config's AWS TLS root set (since
//! 2026-12-12). Off the dev-only log, `aws.roots_pem` must be EXACTLY Amazon Root CA 1–4: the four
//! DER SHA-256 fingerprints below are compiled in here, independently of pb-releaselog's copy, and
//! are never read from dev output, a flag or the environment. Used by the release tool's
//! `sign add` / `sign check` (the signing command) and by the watcher.

use pb_formats::Hash32;

/// SHA-256 of the DER of Amazon Root CA 1, 2, 3 and 4 (the public roots; values computed from the
/// Mozilla CA bundle's Amazon_Root_CA_{1..4}.crt and cross-checked against the published
/// fingerprints).
pub const AMAZON_ROOT_CA_1_4_DER_SHA256: [&str; 4] = [
    "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e",
    "1ba5b2aa8c65401a82960118f80bec4f62304d83cec4713a19c39c011ea46db4",
    "18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4",
    "e35d28419ed02025cfa69038cd623962458da5c695fbdea3c22b0bfb25897092",
];

/// The certificates of one PEM text, in order; None unless it is only CERTIFICATE blocks (and
/// whitespace) and holds at least one.
fn pem_certs(mut s: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while !s.iter().all(|b| b.is_ascii_whitespace()) {
        let (rest, p) = x509_parser::pem::parse_x509_pem(s).ok()?;
        if p.label != "CERTIFICATE" || rest.len() >= s.len() {
            return None;
        }
        out.push(p.contents);
        s = rest;
    }
    (!out.is_empty()).then_some(out)
}

/// Off the dev-only log (keyed on the TRUST ROOT, never a log name): `aws.roots_pem` (ONE string of
/// concatenated PEM certificates, box's final design; a list is refused) must hold exactly Amazon Root CA 1–4,
/// each once, nothing else. Under the dev-only root anything goes (dev names the gate's CA).
pub fn check_aws_roots(trust_root: &Hash32, cfg: &[u8]) -> Result<(), String> {
    if pb_releaselog::is_dev_log(trust_root) {
        return Ok(());
    }
    let bad = |why: &str| {
        Err(format!(
            "box config aws.roots_pem must be exactly Amazon Root CA 1-4 on a log whose trust root {} is not the dev-only root: {why}",
            trust_root.0
        ))
    };
    let v: serde_json::Value = match serde_json::from_slice(cfg) {
        Ok(v) => v,
        Err(_) => return bad("the box config is not JSON"),
    };
    let Some(r) = v.get("aws").and_then(|a| a.get("roots_pem")) else {
        return bad("aws.roots_pem is missing");
    };
    let Some(text) = r.as_str() else {
        return bad("aws.roots_pem is not one string of PEM certificates");
    };
    let Some(ders) = pem_certs(text.as_bytes()) else {
        return bad("aws.roots_pem is not PEM certificates only");
    };
    let got: Vec<String> = ders.iter().map(|d| Hash32::of(d).0).collect();
    let mut sorted = got.clone();
    sorted.sort();
    sorted.dedup();
    if sorted.len() != got.len() {
        return bad("a certificate is listed twice");
    }
    let mut want: Vec<String> = AMAZON_ROOT_CA_1_4_DER_SHA256
        .iter()
        .map(|s| s.to_string())
        .collect();
    want.sort();
    if sorted != want {
        let extra: Vec<&str> = sorted
            .iter()
            .filter(|s| !want.contains(s))
            .map(|s| s.as_str())
            .collect();
        let missing = want.iter().filter(|s| !sorted.contains(s)).count();
        return bad(&format!(
            "{missing} Amazon root(s) missing; other certificate(s) sha256 {}",
            if extra.is_empty() {
                "none".into()
            } else {
                extra.join(", ")
            }
        ));
    }
    Ok(())
}

/// What a box Release's signer/checker needs: `--box-config FILE` is required for
/// a Release naming box_config_sha256 and refused for every other entry; the file must be those
/// bytes; then pb-releaselog's shared rule AND this crate's own Amazon-root pin.
pub fn release_box_config_gate(
    body: &pb_formats::releaselog::EntryBody,
    trust_root: &Hash32,
    box_config: Option<&[u8]>,
) -> Result<(), String> {
    let named = match body {
        pb_formats::releaselog::EntryBody::Release {
            box_config_sha256, ..
        } => box_config_sha256.as_ref(),
        _ => None,
    };
    match (named, box_config) {
        (None, None) => Ok(()),
        (None, Some(_)) => {
            Err("--box-config is only for a Release naming box_config_sha256 (a box release)".into())
        }
        (Some(_), None) => Err(
            "this box Release names a box config: give it with --box-config FILE; nothing is signed without it"
                .into(),
        ),
        (Some(want), Some(bytes)) => {
            let got = Hash32::of(bytes);
            if &got != want {
                return Err(format!(
                    "--box-config is not this Release's box config: sha256 {} != body.box_config_sha256 {}",
                    got.0, want.0
                ));
            }
            pb_releaselog::box_config_refusal(trust_root, bytes)
                .map_err(|e| format!("box config refused: {e}"))?;
            check_aws_roots(trust_root, bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amazon_pems() -> Vec<String> {
        (1..=4)
            .map(|n| {
                std::fs::read_to_string(format!(
                    "{}/tests/vectors/amazon-roots/AmazonRootCA{n}.pem",
                    env!("CARGO_MANIFEST_DIR")
                ))
                .unwrap()
            })
            .collect()
    }
    fn cfg(roots: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"aws": {"roots_pem": roots}})).unwrap()
    }
    const STAGING: &str = "f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9";

    #[test]
    fn the_compiled_fingerprints_are_the_vector_files() {
        let got: Vec<String> = amazon_pems()
            .iter()
            .map(|p| Hash32::of(&crate::attestation::pem_to_der(p.as_bytes()).unwrap()).0)
            .collect();
        assert_eq!(got, AMAZON_ROOT_CA_1_4_DER_SHA256);
    }

    #[test]
    fn formats_71_194_exactly_amazon_root_ca_1_4_off_devonly() {
        let staging = Hash32(STAGING.into());
        let prod_like = Hash32::of(b"prod");
        // Test data only (the library holds no dev-only root).
        let devonly =
            Hash32("37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4".into());
        // This build has no dev-only log: that root is a log like any other.
        assert!(!pb_releaselog::is_dev_log(&devonly));
        let p = amazon_pems();
        let gate_ca = include_str!("../tests/vectors/devroot/root.pem").to_string();
        let ok_concat = cfg(p.concat().into());
        let ok_reordered = cfg(format!("{}{}{}{}", p[3], p[1], p[0], p[2]).into());
        for root in [&staging, &prod_like] {
            check_aws_roots(root, &ok_concat).unwrap();
            check_aws_roots(root, &ok_reordered).unwrap();
        }
        // Permanent negatives (staging and prod-like roots): the gate's CA, alone or added; a
        // root missing; a duplicate; absent; not PEM.
        let negatives: Vec<(&str, Vec<u8>)> = vec![
            ("gate CA only", cfg(gate_ca.clone().into())),
            (
                "gate CA added",
                cfg(format!("{}{gate_ca}", p.concat()).into()),
            ),
            ("three roots", cfg(p[..3].concat().into())),
            ("duplicate", cfg(format!("{}{}", p.concat(), p[3]).into())),
            ("a list", cfg(serde_json::json!([p[0], p[1], p[2], p[3]]))),
            (
                "missing",
                serde_json::to_vec(&serde_json::json!({"aws": {}})).unwrap(),
            ),
            ("not pem", cfg("x".into())),
            ("number", cfg(1.into())),
        ];
        for (what, c) in &negatives {
            for root in [&staging, &prod_like] {
                let e = check_aws_roots(root, c).unwrap_err();
                assert!(e.contains("Amazon Root CA 1-4"), "{what}: {e}");
            }
            // PERMANENT NEGATIVE: the dev-only log's root gets nothing in this build either.
            assert!(
                check_aws_roots(&devonly, c).is_err(),
                "{what} under the dev-only root"
            );
        }
    }
}
