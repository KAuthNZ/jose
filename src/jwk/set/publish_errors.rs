use std::fmt;

/// Why a JWK Set was not published: what would keep its own reader from reading it whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishErrors {
    /// No key to publish.
    Empty,

    /// With more than one key, the key at `index` has no `kid`: it couldn't be taken out by it.
    MissingKid { index: usize },

    /// More than 32 keys, more than a reader takes.
    TooManyKeys,

    /// The key at `index` repeats the `kid` of an earlier one.
    DuplicateKid { index: usize },
}

impl fmt::Display for PublishErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("no key to publish in the JWK Set"),

            Self::MissingKid { index } => write!(f, "key {index} to publish has no kid"),

            Self::TooManyKeys => f.write_str("too many keys to publish in the JWK Set"),

            Self::DuplicateKid { index } => {
                write!(f, "key {index} to publish repeats the kid of another key")
            }
        }
    }
}

impl std::error::Error for PublishErrors {}
