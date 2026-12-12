//! The `caphub` binary wires each library's subcommands; their own suites test the behaviour.
//! Here: every subcommand is reachable, and nothing reachable by a usage or input error exits 0.

use std::process::Command;

fn run(args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_caphub"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
    )
}

#[test]
fn caphub_lists_verify_and_sign() {
    let (code, out) = run(&["--help"]);
    assert_eq!(code, 0, "{out}");
    for sub in ["verify", "sign"] {
        assert!(out.contains(sub), "{sub}: {out}");
    }
}

#[test]
fn caphub_sign_is_wired_with_its_subcommands() {
    let (code, out) = run(&["sign", "--help"]);
    assert_eq!(code, 0, "{out}");
    for sub in [
        "keygen",
        "genesis",
        "genesis-finish",
        "draft",
        "add",
        "check",
        "publish",
        "pin",
    ] {
        assert!(out.contains(sub), "{sub}: {out}");
    }
    // Usage errors are "could not run" (2), never a pass.
    for args in [&["sign"][..], &["sign", "nonsense"], &["sign", "check"]] {
        assert_eq!(run(args).0, 2, "{args:?}");
    }
    // A real caphub-release path through the binary: a store that does not exist cannot be read.
    let (code, out) = run(&[
        "sign",
        "check",
        "--draft",
        "/nonexistent/draft.json",
        "--store",
        "/nonexistent/store",
        "--trust-root",
        &"ab".repeat(32),
    ]);
    assert_eq!(code, 2, "{out}");
}
