use std::fmt;

/// Why a value is not a NumericDate. The claim it belongs to, `exp`, `nbf` or `iat`, is said by
/// the error that wraps this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumericDateErrors {
    /// Before 1970-01-01T00:00:00Z. RFC 7519 §2 doesn't forbid it, but no legitimate token is
    /// issued, valid from or expiring before the epoch.
    Negative,

    /// Not a JSON number.
    WrongType,

    /// After 9999-12-31T23:59:59Z.
    OutOfRange,

    /// A fraction or written with an exponent (`1.5`, `1e9`). Only plain integers are taken, so
    /// nothing is truncated or rounded.
    NotAnInteger,
}

impl fmt::Display for NumericDateErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Negative => "before the epoch",

            Self::WrongType => "not a JSON number",

            Self::OutOfRange => "after 9999-12-31T23:59:59Z",

            Self::NotAnInteger => "not an integer",
        })
    }
}

impl std::error::Error for NumericDateErrors {}
