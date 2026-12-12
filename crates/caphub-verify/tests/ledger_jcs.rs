//! Strict I-JSON JCS edges beyond pb-ledger's vectors (FORMATS §49.1: re-canonicalise with strict
//! I-JSON JCS, no duplicate keys, integers within ±(2^53−1), depth at most 64; a refusal makes the
//! record invalid).

use caphub_verify::ledger::jcs::{canonicalize, JcsError, MAX_DEPTH};

fn ok(input: &str) -> String {
    String::from_utf8(canonicalize(input.as_bytes()).unwrap_or_else(|e| panic!("{input:?}: {e}")))
        .unwrap()
}

fn err(input: &str) -> JcsError {
    canonicalize(input.as_bytes())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .expect_err(input)
}

#[test]
fn spec_formats_49_1_number_grammar_is_strict_json() {
    for bad in [
        "01",
        "-01",
        "1.",
        ".5",
        "1e",
        "1e+",
        "1E-",
        "-",
        "+1",
        "--1",
        "1.e2",
        "0x10",
        "Infinity",
        "-Infinity",
        "1_000",
        "[01]",
        "[1.]",
        "{\"a\":.5}",
    ] {
        assert!(
            matches!(err(bad), JcsError::Syntax(_)),
            "{bad:?} must be a syntax error"
        );
    }
}

#[test]
fn spec_formats_49_1_integers_in_any_notation_within_safe_range() {
    let cases = [
        ("-0", "0"),
        ("-0.0", "0"),
        ("0e999", "0"),
        ("-0E+5", "0"),
        ("1E2", "100"),
        ("1e+2", "100"),
        ("1e-0", "1"),
        ("10e-1", "1"),
        ("0.5e1", "5"),
        ("1e15", "1000000000000000"),
        ("9007199254740991", "9007199254740991"),
        ("-9007199254740991", "-9007199254740991"),
        ("9.007199254740991e15", "9007199254740991"),
        ("90071992547409910e-1", "9007199254740991"),
        ("[1.0,2e0,-3.00]", "[1,2,-3]"),
    ];
    for (input, want) in cases {
        assert_eq!(ok(input), want, "{input}");
    }
}

#[test]
fn spec_formats_49_1_numbers_outside_safe_integers_are_refused() {
    for bad in [
        "9007199254740992",
        "-9007199254740992",
        "9007199254740993",
        "1e16",
        "-1e16",
        "1e999",
        "1e99999999999999999999",
        "9.007199254740992e15",
        "0.1",
        "1e-1",
        "1.5e0",
        "123456789012345678901234567890",
    ] {
        assert!(
            matches!(err(bad), JcsError::Number(_)),
            "{bad:?} must be refused as a number"
        );
    }
    // A tiny fraction behind many zeros is still a fraction.
    let tiny = format!("0.{}1", "0".repeat(20_000));
    assert!(matches!(err(&tiny), JcsError::Number(_)));
}

#[test]
fn spec_formats_49_1_every_escape_canonicalises_like_ecmascript() {
    // \/ is unescaped, the short escapes stay short, other controls are \u00xx lower-case.
    assert_eq!(ok(r#""\"\\\/\b\f\n\r\t""#), r#""\"\\/\b\f\n\r\t""#);
    assert_eq!(ok(r#""\u0000\u001F\u0001""#), r#""\u0000\u001f\u0001""#);
    // DEL and non-ASCII come out literal.
    assert_eq!(ok(r#""\u007fé""#), "\"\u{7f}\u{e9}\"");
    // A valid surrogate pair becomes one literal scalar.
    assert_eq!(ok(r#""😀""#), "\"\u{1F600}\"");
    assert_eq!(ok(r#""😀""#), "\"\u{1F600}\"");
}

#[test]
fn spec_formats_49_1_bad_escapes_and_surrogates_are_refused() {
    for bad in [
        r#""\ud800\ud800""#, // high then high
        r#""\ud800A""#,      // high then a non-surrogate
        r#""\ud800x""#,      // high then a raw character
        r#""\udc00\ud800""#, // low then high
    ] {
        assert!(
            matches!(err(bad), JcsError::LoneSurrogate(_)),
            "{bad:?} must be a lone surrogate"
        );
    }
    for bad in [
        r#""\x41""#,
        r#""\u12""#,
        r#""\u12G4""#,
        r#""\U0041""#,
        r#""\"#,
        r#""abc"#,
        "\"a\tb\"",
        "\"a\nb\"",
    ] {
        assert!(
            matches!(err(bad), JcsError::Syntax(_)),
            "{bad:?} must be a syntax error"
        );
    }
}

#[test]
fn spec_formats_49_1_depth_64_is_accepted_65_is_refused() {
    let nest = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    assert_eq!(ok(&nest(MAX_DEPTH)), nest(MAX_DEPTH));
    assert_eq!(err(&nest(MAX_DEPTH + 1)), JcsError::Depth);
    // Objects count the same as arrays.
    let objs = |n: usize| format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n));
    assert_eq!(ok(&objs(MAX_DEPTH)), objs(MAX_DEPTH));
    assert_eq!(err(&objs(MAX_DEPTH + 1)), JcsError::Depth);
    // Mixed nesting.
    let mixed = format!(
        "{}{}",
        "[{\"a\":".repeat(MAX_DEPTH / 2 + 1),
        "}]".repeat(MAX_DEPTH / 2 + 1)
    );
    assert_eq!(err(&mixed), JcsError::Depth);
}

#[test]
fn spec_formats_49_1_structure_and_literals_are_strict() {
    for bad in [
        "",
        " \n\t\r",
        "tru",
        "nul",
        "True",
        "NULL",
        "[1,]",
        "{\"a\":1,}",
        "[,1]",
        "{,}",
        "{1:1}",
        "{a:1}",
        "{\"a\" 1}",
        "{\"a\":}",
        "[1 2]",
        "\u{c}1",
        "1\u{c}",
        "\u{a0}1",
        "{} {}",
        "[",
        "{",
    ] {
        assert!(
            matches!(err(bad), JcsError::Syntax(_)),
            "{bad:?} must be a syntax error"
        );
    }
    // RFC 8259 whitespace around tokens is accepted and dropped.
    assert_eq!(
        ok(" \t\r\n{ \"b\" : [ 1 , null ] , \"a\" : true }\n"),
        r#"{"a":true,"b":[1,null]}"#
    );
    assert_eq!(ok("null"), "null");
    assert_eq!(ok("false"), "false");
    assert_eq!(ok("\"\""), "\"\"");
}

#[test]
fn spec_formats_49_1_duplicates_only_within_one_object() {
    // The same key at different levels or in sibling objects is fine.
    assert_eq!(ok(r#"{"a":{"a":{"a":1}}}"#), r#"{"a":{"a":{"a":1}}}"#);
    assert_eq!(ok(r#"[{"a":1},{"a":2}]"#), r#"[{"a":1},{"a":2}]"#);
    // A duplicate in a nested object is refused, wherever it is.
    assert!(matches!(
        err(r#"{"x":[{"b":1,"b":2}]}"#),
        JcsError::DuplicateKey(_)
    ));
    // Keys equal after unescaping are duplicates.
    assert!(matches!(err(r#"{"é":1,"é":2}"#), JcsError::DuplicateKey(_)));
}

#[test]
fn spec_formats_49_1_input_must_be_utf8_without_bom() {
    assert_eq!(canonicalize(b"\"\xff\""), Err(JcsError::Utf8));
    assert_eq!(canonicalize(b"\"\xc3\""), Err(JcsError::Utf8));
    assert!(matches!(
        canonicalize(b"\xef\xbb\xbf{}"),
        Err(JcsError::Syntax(0))
    ));
}

/// Hostile-size inputs finish in linear time (a quadratic strip or duplicate scan would take
/// minutes at these sizes in a debug build).
#[test]
fn spec_formats_49_1_hostile_sizes_are_linear() {
    let limit = std::time::Duration::from_secs(10);
    let zeros = format!("0.{}1", "0".repeat(1 << 20));
    let t = std::time::Instant::now();
    assert!(matches!(err(&zeros), JcsError::Number(_)));
    let whole = format!("0.{}e{}", "0".repeat(1 << 20), 1 << 20);
    // Refused like pb-ledger (over 40 characters, exponent over 3 digits), and fast.
    assert!(matches!(err(&whole), JcsError::Number(_)));
    assert!(t.elapsed() < limit, "1 MiB of zeros took {:?}", t.elapsed());

    let n = 200_000;
    let mut obj = String::from("{");
    for i in 0..n {
        obj.push_str(&format!("\"k{i}\":{i},"));
    }
    let distinct = format!("{}\"last\":0}}", obj);
    let t = std::time::Instant::now();
    let out = canonicalize(distinct.as_bytes()).unwrap();
    assert!(out.starts_with(b"{\"k0\":0,\"k1\":1,\"k10\":10,"));
    assert!(t.elapsed() < limit, "{n} keys took {:?}", t.elapsed());
    // The same object with its last key repeating the first is refused.
    let dup = format!("{}\"k0\":0}}", obj);
    let t = std::time::Instant::now();
    assert!(matches!(err(&dup), JcsError::DuplicateKey(_)));
    assert!(
        t.elapsed() < limit,
        "{n} keys + duplicate took {:?}",
        t.elapsed()
    );
}

#[test]
fn spec_formats_49_1_jcs_number_grammar_matches_pb_ledger_go() {
    use caphub_verify::ledger::jcs::canonicalize;
    // pb-ledger core/jcs.go: exponents of more than 3 digits, and fraction/exponent forms longer
    // than 40 characters, are refused even when the value would be a safe integer.
    for bad in [
        "0e1000",
        "1e0002",
        &format!("1.{}", "0".repeat(41)),
        "-1E-0001",
    ] {
        assert!(canonicalize(bad.as_bytes()).is_err(), "{bad}");
    }
    for (ok, want) in [
        ("1e2", "100"),
        ("1E+002", "100"),
        (&format!("1.{}", "0".repeat(38)) as &str, "1"),
        ("-0", "0"),
    ] {
        assert_eq!(
            canonicalize(ok.as_bytes()).unwrap(),
            want.as_bytes(),
            "{ok}"
        );
    }
}
