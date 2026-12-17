use crate::key::Key;

use crate::jwa::Rs256;

use crate::jwa::Rs384;

use crate::jwa::Rs512;

use crate::jwa::Ps256;

use crate::jwa::Ps384;

use crate::jwa::Ps512;

use crate::key::Public;

use crate::jws::Verifier;

use crate::jws::VerifierErrors;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

use aws_lc_rs::signature::ParsedPublicKey;

use crate::jws::verification::sealed::Sealed;

/// `signature` over `signing_input`, with the key parsed for its algorithm, which hashes it too.
/// aws-lc refuses a signature not exactly as long as `n` (RFC 8017 §8.1.2 and §8.2.2, step 1) and
/// an integer not below `n` (§5.2.2, step 1).
fn verify_with(
    key: &ParsedPublicKey,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), VerifierErrors> {
    key.verify_sig(signing_input, signature)
        .map_err(|_| VerifierErrors::InvalidSignature)
}

/// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 §3.3). aws-lc writes the DigestInfo and the hash it
/// expects and compares them byte for byte with what the signature holds, never parsing it:
/// nothing can hide after the hash.
impl Verifier for Key<Public<Rs256>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs256::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify_with(&self.held().aws_lc().rs256, signing_input, signature)
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-384 (RFC 7518 §3.3), as [`Rs256`].
impl Verifier for Key<Public<Rs384>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs384::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify_with(&self.held().aws_lc().rs384, signing_input, signature)
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-512 (RFC 7518 §3.3), as [`Rs256`].
impl Verifier for Key<Public<Rs512>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs512::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify_with(&self.held().aws_lc().rs512, signing_input, signature)
    }
}

/// RSASSA-PSS with SHA-256, MGF1 with SHA-256, and a salt as long as the hash (RFC 7518 §3.5): a
/// salt of any other length is refused, never looked for.
impl Verifier for Key<Public<Ps256>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps256::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify_with(&self.held().aws_lc().ps256, signing_input, signature)
    }
}

/// RSASSA-PSS with SHA-384, as [`Ps256`].
impl Verifier for Key<Public<Ps384>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps384::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify_with(&self.held().aws_lc().ps384, signing_input, signature)
    }
}

/// RSASSA-PSS with SHA-512, as [`Ps256`].
impl Verifier for Key<Public<Ps512>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps512::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify_with(&self.held().aws_lc().ps512, signing_input, signature)
    }
}

impl Sealed for Key<Public<Rs256>> {}

impl Sealed for Key<Public<Rs384>> {}

impl Sealed for Key<Public<Rs512>> {}

impl Sealed for Key<Public<Ps256>> {}

impl Sealed for Key<Public<Ps384>> {}

impl Sealed for Key<Public<Ps512>> {}
