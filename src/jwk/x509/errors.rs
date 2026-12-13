use std::fmt;

/// Why the `x5c` of a JWK was refused (RFC 7517 §4.7). A certificate is said by its index in the
/// array, never by what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateErrors {
    /// An empty array: no first certificate to carry the key.
    Empty,

    /// Not base64 with its padding, in the alphabet of RFC 4648 §4: `x5c` is not base64url.
    NotBase64 { index: usize },

    /// Not one X.509 certificate in strict DER, with nothing after it.
    NotACertificate { index: usize },

    /// The first certificate carries a key of an algorithm no JWK here is compared with:
    /// RSASSA-PSS among them, whose certificates a JWK of `kty` RSA does not say.
    UnsupportedKey,

    /// The key of the first certificate does not decode as its algorithm says it is.
    MalformedKey,

    /// The key of the first certificate is not the key of the JWK (RFC 7517 §4.7).
    KeyMismatch,

    /// On a symmetric key, which has no public key for a certificate to carry.
    SecretKey,
}

impl fmt::Display for CertificateErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("`x5c` is empty"),

            Self::NotBase64 { index } => write!(f, "`x5c` certificate {index} is not base64"),

            Self::NotACertificate { index } => {
                write!(
                    f,
                    "`x5c` certificate {index} is not an X.509 certificate in DER"
                )
            }

            Self::UnsupportedKey => {
                f.write_str("the first `x5c` certificate has a key of no algorithm compared")
            }

            Self::MalformedKey => {
                f.write_str("the key of the first `x5c` certificate is malformed")
            }

            Self::KeyMismatch => {
                f.write_str("the first `x5c` certificate does not carry the key of the JWK")
            }

            Self::SecretKey => f.write_str("`x5c` came with a secret key"),
        }
    }
}

impl std::error::Error for CertificateErrors {}
