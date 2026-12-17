use crate::header::media_type::media_type_matches;

/// Value of `typ` for a token type (RFC 7515 §4.1.9), carried by a marker type so that the
/// signer and the verifier read the literal from a single place.
///
/// ```ignore
/// struct AccessToken;
///
/// impl TokenType for AccessToken {
///     const TYP: &'static str = "at+jwt";
/// }
/// ```
pub trait TokenType {
    const TYP: &'static str;

    /// Whether a received `typ` is this one: with or without `application/`, whatever the case
    /// (RFC 7515 §4.1.9).
    fn matches(typ: &str) -> bool {
        media_type_matches(typ, Self::TYP)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ClientAuthentication;

    impl TokenType for ClientAuthentication {
        const TYP: &'static str = "client-authentication+jwt";
    }

    #[test]
    fn matches_with_or_without_prefix_and_case() {
        for typ in [
            "client-authentication+jwt",
            "Client-Authentication+JWT",
            "application/client-authentication+jwt",
            "APPLICATION/client-authentication+jwt",
        ] {
            assert!(ClientAuthentication::matches(typ), "{typ}");
        }

        for typ in [
            "at+jwt",
            "client-authentication",
            "client-authentication+jwt ",
            "text/client-authentication+jwt",
            "",
        ] {
            assert!(!ClientAuthentication::matches(typ), "{typ:?}");
        }
    }
}
