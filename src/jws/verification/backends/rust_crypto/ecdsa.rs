use crate::key::Key;

use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::key::Public;

use crate::jws::Verifier;

use crate::jws::VerifierErrors;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

use p256::ecdsa::signature::Verifier as _;

use crate::jws::verification::sealed::Sealed;

/// P-256 and SHA-256 (RFC 7518 §3.4): `R‖S`, 32 bytes each, as the signer writes it. DER, any
/// other length, and an `R` or `S` that is zero or not below the order of the group are refused.
impl Verifier for Key<Public<Es256>> {
    fn alg(&self) -> SigningAlgorithm {
        Es256::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let signature = p256::ecdsa::Signature::from_slice(signature)
            .map_err(|_| VerifierErrors::InvalidSignature)?;

        p256::ecdsa::VerifyingKey::from(self.held().public_key())
            .verify(signing_input, &signature)
            .map_err(|_| VerifierErrors::InvalidSignature)
    }
}

/// P-384 and SHA-384 (RFC 7518 §3.4): `R‖S`, 48 bytes each. Refused as [`Es256`].
impl Verifier for Key<Public<Es384>> {
    fn alg(&self) -> SigningAlgorithm {
        Es384::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let signature = p384::ecdsa::Signature::from_slice(signature)
            .map_err(|_| VerifierErrors::InvalidSignature)?;

        p384::ecdsa::VerifyingKey::from(self.held().public_key())
            .verify(signing_input, &signature)
            .map_err(|_| VerifierErrors::InvalidSignature)
    }
}

/// P-521 and SHA-512 (RFC 7518 §3.4): `R‖S`, 66 bytes each, its zeros at the start kept: a
/// shortened one is refused by its length. Refused as [`Es256`].
impl Verifier for Key<Public<Es512>> {
    fn alg(&self) -> SigningAlgorithm {
        Es512::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let signature = p521::ecdsa::Signature::from_slice(signature)
            .map_err(|_| VerifierErrors::InvalidSignature)?;

        p521::ecdsa::VerifyingKey::from(self.held().public_key())
            .verify(signing_input, &signature)
            .map_err(|_| VerifierErrors::InvalidSignature)
    }
}

impl Sealed for Key<Public<Es256>> {}

impl Sealed for Key<Public<Es384>> {}

impl Sealed for Key<Public<Es512>> {}
