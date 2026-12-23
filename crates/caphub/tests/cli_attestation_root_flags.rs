//! No stand-in support in any build, and the attestation root
//! comes ONLY from the signed box config. No verify command offers `--local` or
//! `--attestation-root`, none reads a root from the environment, and every one offers
//! `--box-config`.

use std::process::Command;

fn caphub(args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args(args)
        .env("PB_STANDIN_ROOT", "/nonexistent")
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
    )
}

#[test]
fn spec_formats_71_193_no_root_flag_or_env_only_box_config() {
    for cmd in ["box", "file", "cert", "stream"] {
        let (code, out) = caphub(&["verify", cmd, "--help"]);
        assert_eq!(code, 0, "{cmd}: {out}");
        assert!(out.contains("--box-config"), "{cmd} --help: {out}");
        for gone in [
            "--local",
            "--attestation-root",
            "PB_STANDIN_ROOT",
            "stand-in",
        ] {
            assert!(!out.contains(gone), "{cmd} --help offers {gone}: {out}");
        }
        for flag in ["--local", "--attestation-root"] {
            let (code, out) = caphub(&["verify", cmd, flag]);
            assert_eq!(code, 2, "{cmd} {flag}: {out}");
            assert!(
                out.contains(&format!("unexpected argument '{flag}'")),
                "{cmd} {flag}: {out}"
            );
        }
    }
}
