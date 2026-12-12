use std::fmt;

/// Why a span is not a leeway for `exp` and `nbf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeewayErrors {
    /// More than five minutes, past the "few minutes" of RFC 7519 §4.1.4 and §4.1.5: a leeway that
    /// long no longer accounts for clock skew, it lengthens every token.
    TooLong,

    /// A fraction of a second: a NumericDate is whole seconds, and nothing is truncated or
    /// rounded.
    NotWholeSeconds,
}

impl fmt::Display for LeewayErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "the leeway is longer than five minutes",

            Self::NotWholeSeconds => "the leeway is not whole seconds",
        })
    }
}

impl std::error::Error for LeewayErrors {}
