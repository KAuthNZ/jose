use std::fmt;

/// Why the material of an RSA key was refused: what the key is, whatever it was written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaKeyErrors {
    /// A modulus of less than 2048 bits.
    TooShort,

    /// A modulus of more than 4096 bits.
    TooLong,

    /// An even modulus, which no RSA key has.
    EvenModulus,

    /// A modulus with the fingerprint of ROCA (CVE-2017-15361): made by the RSALib of Infineon,
    /// whose private key can be recovered from it.
    RocaFingerprint,

    /// A public exponent other than 65537.
    UnsupportedExponent,

    /// Private components that are not one key with the modulus and the public exponent.
    KeyMismatch,

    /// The backend refused a public key these rules took: refused rather than assumed to pass.
    BackendRefused,
}

impl fmt::Display for RsaKeyErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooShort => "modulus shorter than 2048 bits",

            Self::TooLong => "modulus longer than 4096 bits",

            Self::EvenModulus => "modulus is even",

            Self::RocaFingerprint => "modulus made by the RSALib of ROCA (CVE-2017-15361)",

            Self::UnsupportedExponent => "public exponent other than 65537",

            Self::KeyMismatch => "the private components are not the key of the public key",

            Self::BackendRefused => "the RSA backend refused the public key",
        })
    }
}

impl std::error::Error for RsaKeyErrors {}
