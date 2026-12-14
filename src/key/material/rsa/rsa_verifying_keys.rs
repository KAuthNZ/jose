use aws_lc_rs::encoding::AsDer;

use aws_lc_rs::signature::RsaParameters;

use aws_lc_rs::signature::ParsedPublicKey;

use aws_lc_rs::signature::UnparsedPublicKey;

use aws_lc_rs::signature::RsaPublicKeyComponents;

use super::errors::RsaKeyErrors;

/// The public key as aws-lc verifies with it, parsed once for each RSA algorithm: aws-lc binds a
/// parsed key to the algorithm it was parsed for, and parsing it again on each signature takes a
/// fifth more than verifying it.
#[derive(Debug, Clone)]
pub(crate) struct RsaVerifyingKeys {
    pub(crate) rs256: ParsedPublicKey,

    pub(crate) rs384: ParsedPublicKey,

    pub(crate) rs512: ParsedPublicKey,

    pub(crate) ps256: ParsedPublicKey,

    pub(crate) ps384: ParsedPublicKey,

    pub(crate) ps512: ParsedPublicKey,
}

impl RsaVerifyingKeys {
    /// `n` and `e`, big endian without leading zeros, handed to aws-lc as a
    /// `SubjectPublicKeyInfo` (RFC 5280 §4.1).
    pub(super) fn new(n: &[u8], e: &[u8]) -> Result<Self, RsaKeyErrors> {
        let spki = RsaPublicKeyComponents { n, e }
            .as_der()
            .map_err(|_| RsaKeyErrors::BackendRefused)?;

        let parsed = |algorithm: &'static RsaParameters| {
            UnparsedPublicKey::new(algorithm, spki.as_ref())
                .parse()
                .map_err(|_| RsaKeyErrors::BackendRefused)
        };

        Ok(Self {
            rs256: parsed(&aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256)?,
            rs384: parsed(&aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA384)?,
            rs512: parsed(&aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA512)?,
            ps256: parsed(&aws_lc_rs::signature::RSA_PSS_2048_8192_SHA256)?,
            ps384: parsed(&aws_lc_rs::signature::RSA_PSS_2048_8192_SHA384)?,
            ps512: parsed(&aws_lc_rs::signature::RSA_PSS_2048_8192_SHA512)?,
        })
    }
}
