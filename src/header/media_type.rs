/// A `typ` or `cty` value (RFC 7515 §4.1.9, §4.1.10): `name` or `name/name`, each a
/// `restricted-name` of RFC 6838 §4.2. `application/` is allowed: leaving it out is only
/// recommended.
///
/// `const` so that `typ::<T>()` and `cty::<C>()` check the literal of the marker when building.
pub(crate) const fn is_media_type(value: &str) -> bool {
    let mut rest = value.as_bytes();

    let mut name_len = 0;

    let mut slashes = 0;

    while let [byte, tail @ ..] = rest {
        rest = tail;

        if *byte == b'/' {
            if name_len == 0 || slashes == 1 {
                return false;
            }

            slashes += 1;
            name_len = 0;

            continue;
        }

        let allowed = match *byte {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => true,

            // Never the first character of a name.
            b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+' => name_len > 0,

            _ => false,
        };

        name_len += 1;

        if !allowed || name_len > 127 {
            return false;
        }
    }

    name_len > 0
}

/// Compares the `typ` or `cty` of a received token with the expected one. Media type names are
/// case-insensitive, and a value without `/` means the same with `application/` in front
/// (RFC 7515 §4.1.9), so the prefix is dropped from both sides before comparing.
pub(crate) fn media_type_matches(actual: &str, expected: &str) -> bool {
    fn bare(value: &str) -> &str {
        const PREFIX: &str = "application/";

        match value.get(..PREFIX.len()) {
            Some(start) if start.eq_ignore_ascii_case(PREFIX) => {
                value.get(PREFIX.len()..).unwrap_or(value)
            }

            _ => value,
        }
    }

    bare(actual).eq_ignore_ascii_case(bare(expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_same_value_whatever_the_case() {
        assert!(media_type_matches("at+jwt", "at+jwt"));
        assert!(media_type_matches("AT+JWT", "at+jwt"));
        assert!(media_type_matches("JWT", "jwt"));
    }

    #[test]
    fn the_application_prefix_is_optional_on_either_side() {
        assert!(media_type_matches("application/at+jwt", "at+jwt"));
        assert!(media_type_matches("at+jwt", "application/at+jwt"));
        assert!(media_type_matches("APPLICATION/AT+JWT", "at+jwt"));
    }

    #[test]
    fn different_values_do_not_match() {
        for actual in [
            "JWT",
            "at+jwt ",
            "",
            "text/at+jwt",
            "application/application/at+jwt",
            "application/",
        ] {
            assert!(!media_type_matches(actual, "at+jwt"), "{actual:?}");
        }
    }

    #[test]
    fn a_cut_inside_a_character_does_not_panic() {
        // Byte 12, the end of the prefix, falls inside the emoji.
        assert!(!media_type_matches("applicati😀", "x"));
        assert!(media_type_matches("applicati😀", "APPLICATI😀"));

        for text in ["aé😀b", "👨\u{200d}👩\u{200d}👧", "🇨🇴"] {
            for end in 0..=text.len() {
                if let Some(part) = text.get(..end) {
                    assert!(media_type_matches(part, part));
                }
            }
        }
    }

    #[test]
    fn accepts_the_values_in_use() {
        for value in [
            "JWT",
            "at+jwt",
            "dpop+jwt",
            "client-authentication+jwt",
            "token-introspection+jwt",
            "application/at+jwt",
            "application/jose+json",
            "vnd.example.v1+jwt",
        ] {
            assert!(is_media_type(value), "{value}");
        }
    }

    #[test]
    fn refuses_what_is_not_a_media_type() {
        for value in [
            "",
            "/",
            "/jwt",
            "application/",
            "a/b/c",
            "at jwt",
            " at+jwt",
            "at+jwt ",
            "+jwt",
            "application/+jwt",
            "at+jwt; charset=utf-8",
            "at\u{0}jwt",
            "at\njwt",
            "at+jwté",
            "😀",
            "\"jwt\"",
        ] {
            assert!(!is_media_type(value), "{value:?}");
        }
    }

    #[test]
    fn each_name_is_at_most_127_characters() {
        let longest = "a".repeat(127);

        assert!(is_media_type(&longest));
        assert!(is_media_type(&format!("{longest}/{longest}")));

        assert!(!is_media_type(&"a".repeat(128)));
        assert!(!is_media_type(&format!("{longest}/{}", "a".repeat(128))));
    }
}
