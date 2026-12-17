use std::fmt;

/// Why a span is not how long a token is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifetimeErrors {
    /// Zero: its `exp` would be where it starts to be valid, and a token is valid only before its
    /// `exp` (RFC 7519 §4.1.4), so it would never be.
    Zero,

    /// A fraction of a second: a NumericDate is whole seconds, and nothing is truncated or
    /// rounded.
    NotWholeSeconds,
}

impl fmt::Display for LifetimeErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Zero => "the lifetime is zero",

            Self::NotWholeSeconds => "the lifetime is not whole seconds",
        })
    }
}

impl std::error::Error for LifetimeErrors {}
