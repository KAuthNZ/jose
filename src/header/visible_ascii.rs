/// Whether every byte of a custom name, of a claim or of a header parameter, is visible ASCII
/// (`!` to `~`). Stricter than RFC 7519 and RFC 7515, which allow any string: what it keeps out
/// are control characters (Cc), the format characters that hide or reorder text (Cf: `U+202E`
/// shows `pxe` as `exp`, `U+200B` is invisible), the line separators (`U+2028`, `U+2029`),
/// spaces, and letters that look like others (`а` for `a`). A collision-resistant name is a URI
/// (RFC 7519 §4.2), so it fits.
///
/// `const` so that the names of an [`Extensions`](crate::header::Extensions) are checked when
/// building.
pub(crate) const fn is_visible_ascii(name: &str) -> bool {
    let mut rest = name.as_bytes();

    while let [byte, tail @ ..] = rest {
        if !matches!(*byte, b'!'..=b'~') {
            return false;
        }

        rest = tail;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_visible_ascii_are_allowed() {
        for name in ["tenant", "https://kauthnz.example/roles", "x5t#S256", "a!~"] {
            assert!(is_visible_ascii(name), "{name:?}");
        }
    }

    #[test]
    fn anything_that_hides_or_disguises_a_name_is_not() {
        for name in [
            "a b",
            "a\tb",
            "a\nb",
            "\0",
            "a\u{7f}",
            "c1\u{85}",
            "\u{202e}pxe",
            "e\u{200b}xp",
            "\u{feff}exp",
            "ex\u{2060}p",
            "line\u{2028}",
            "\u{0430}ud",
            "caf\u{e9}",
        ] {
            assert!(!is_visible_ascii(name), "{name:?}");
        }
    }
}
