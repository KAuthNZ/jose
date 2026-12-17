use crate::header::media_type::media_type_matches;

/// Value of `cty` for a payload content type (RFC 7515 §4.1.10), carried by a marker type like
/// [`TokenType`](crate::header::typ::TokenType). `JWT` is the one with a meaning of its own: a
/// nested JWT (RFC 7519 §5.2).
pub trait ContentType {
    const CTY: &'static str;

    /// Whether a received `cty` is this one: with or without `application/`, whatever the case
    /// (RFC 7515 §4.1.10).
    fn matches(cty: &str) -> bool {
        media_type_matches(cty, Self::CTY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NestedJwt;

    impl ContentType for NestedJwt {
        const CTY: &'static str = "JWT";
    }

    #[test]
    fn matches_with_or_without_prefix_and_case() {
        assert!(NestedJwt::matches("JWT"));
        assert!(NestedJwt::matches("jwt"));
        assert!(NestedJwt::matches("application/jwt"));

        assert!(!NestedJwt::matches("at+jwt"));
        assert!(!NestedJwt::matches("text/jwt"));
    }
}
