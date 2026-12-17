use std::fmt;

/// Rules on the protected header that signing and verifying both apply. No variant carries
/// text from the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderErrors {
    /// Longer than the size limit of the protected header: serialized when signing, encoded or
    /// decoded when verifying.
    TooLarge,

    /// A registered parameter with a value of the wrong type or shape. The name is the one this
    /// library knows, not the one in the token.
    InvalidParam(&'static str),
}

impl fmt::Display for HeaderErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("protected header larger than the limit"),

            Self::InvalidParam(name) => write!(f, "invalid `{name}` header parameter"),
        }
    }
}

impl std::error::Error for HeaderErrors {}
