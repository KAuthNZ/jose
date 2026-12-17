use std::fmt;

/// Why a span is not how long after its `iat` a token starts to be valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelayErrors {
    /// A fraction of a second: a NumericDate is whole seconds, and nothing is truncated or
    /// rounded.
    NotWholeSeconds,
}

impl fmt::Display for DelayErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotWholeSeconds => "the delay is not whole seconds",
        })
    }
}

impl std::error::Error for DelayErrors {}
