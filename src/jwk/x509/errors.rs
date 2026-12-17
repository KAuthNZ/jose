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

    /// The first certificate carries a key no JWK here is compared with: of an algorithm or a
    /// curve no JWK here is read as, RSASSA-PSS among them, whose certificates a JWK of `kty` RSA
    /// does not say; or an EC point compressed, which RFC 5480 §2.2 lets it carry and nothing
    /// here decompresses.
    UnsupportedKey,

    /// The key of the first certificate, or its parameters, are not what its algorithm says.
    MalformedKey,

    /// The key of the first certificate is not the key of the JWK (RFC 7517 §4.7).
    KeyMismatch,

    /// On a symmetric key, which has no public key for a certificate to carry.
    SecretKey,

    /// `x5t#S256` not unpadded base64url (RFC 7517 §4.9).
    ThumbprintNotBase64url,

    /// `x5t#S256` is not the SHA-256 of the DER of the first certificate (RFC 7517 §4.9).
    ThumbprintMismatch,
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
                f.write_str("the first `x5c` certificate has a key that is not compared")
            }

            Self::MalformedKey => {
                f.write_str("the key of the first `x5c` certificate is malformed")
            }

            Self::KeyMismatch => {
                f.write_str("the first `x5c` certificate does not carry the key of the JWK")
            }

            Self::SecretKey => f.write_str("`x5c` came with a secret key"),

            Self::ThumbprintNotBase64url => f.write_str("`x5t#S256` is not base64url"),

            Self::ThumbprintMismatch => {
                f.write_str("`x5t#S256` is not the thumbprint of the first `x5c` certificate")
            }
        }
    }
}

impl std::error::Error for CertificateErrors {}
