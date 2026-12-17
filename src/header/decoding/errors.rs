use std::fmt;

/// The protected header as it came. Verifying only: when signing, this library encodes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderDecodingErrors {
    /// Not canonical base64url, or padded.
    NotBase64Url,

    NotJson,

    NotAnObject,

    /// A member name more than once, escaped or not, in the header (RFC 7515 §4) or in any object
    /// inside it, as its `jwk`: no two parsers read a different key.
    DuplicateParams,
}

impl fmt::Display for HeaderDecodingErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotJson => "protected header is not JSON",

            Self::NotAnObject => "protected header is not a JSON object",

            Self::NotBase64Url => "protected header is not canonical base64url",

            Self::DuplicateParams => "protected header repeats a member name",
        })
    }
}

impl std::error::Error for HeaderDecodingErrors {}
