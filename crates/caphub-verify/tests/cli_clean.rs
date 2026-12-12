//! `cli::clean`: attacker text is printed without anything that can drive or disguise the
//! operator's terminal.

use caphub_verify::cli::clean;

#[test]
fn clean_drops_control_and_shows_invisible_characters() {
    // Control characters (ESC, BEL, CR, LF) are dropped.
    assert_eq!(clean("ok\x1b[31mred\x07\r\n"), "ok[31mred");
    // Characters that reorder or hide text are shown as a visible escape, never applied: RLO
    // would make "gpj.exe" display reversed; a hidden zero-width space would make a refusal read
    // as `"caphub-box" is not caphub-box`.
    assert_eq!(clean("file\u{202E}gpj.exe"), "file\\u{202e}gpj.exe");
    assert_eq!(clean("caphub-box\u{200B}"), "caphub-box\\u{200b}");
    assert_eq!(
        clean("a\u{FEFF}b\u{2066}c\u{2069}d\u{00AD}e\u{2028}f\u{2029}g\u{E0041}h"),
        "a\\u{feff}b\\u{2066}c\\u{2069}d\\u{ad}e\\u{2028}f\\u{2029}g\\u{e0041}h"
    );
    // Characters that render blank (Hangul fillers, variation selectors, a combining grapheme
    // joiner) are shown too: "caphub-box\u{3164}" must not look like "caphub-box".
    assert_eq!(clean("caphub-box\u{3164}"), "caphub-box\\u{3164}");
    assert_eq!(
        clean("a\u{FE0F}b\u{034F}c\u{1D173}d"),
        "a\\u{fe0f}b\\u{34f}c\\u{1d173}d"
    );
    // Ordinary non-ASCII text is kept.
    assert_eq!(clean("Zürich – 東京"), "Zürich – 東京");
    // Bounded, also when escapes expand the text.
    assert_eq!(clean("x".repeat(1000)).chars().count(), 300);
    assert!(clean("\u{200B}".repeat(1000)).chars().count() <= 300);
}
