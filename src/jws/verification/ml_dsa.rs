use crate::key::Key;

use ml_dsa::Signature;

use crate::key::Public;

use ml_dsa::MlDsaParams;

use crate::jwa::MlDsa44;

use crate::jwa::MlDsa65;

use crate::jwa::MlDsa87;

use super::sealed::Sealed;

use ml_dsa::EncodedSignature;

use super::verifier::Verifier;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

use crate::key::material::MlDsaPublicKey;

use super::verifier_errors::VerifierErrors;

/// ML-DSA as RFC 9964 §5 verifies: pure (FIPS 204 Algorithm 3), with an empty context. Before it
/// is checked, a signature of another length is refused, and so is one `sigDecode` (Algorithm 27)
/// does not read: a `z` out of its bound, or a hint not written the one way it can be, so a
/// signature can't be bent into another one that also verifies.
fn verify_with<P>(
    key: &MlDsaPublicKey<P>,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), VerifierErrors>
where
    P: MlDsaParams,
{
    let encoded = <&EncodedSignature<P>>::try_from(signature)
        .map_err(|_| VerifierErrors::InvalidSignature)?;

    let signature = Signature::<P>::decode(encoded).ok_or(VerifierErrors::InvalidSignature)?;

    if key
        .verifying_key()
        .verify_with_context(signing_input, &[], &signature)
    {
        Ok(())
    } else {
        Err(VerifierErrors::InvalidSignature)
    }
}

impl Verifier for Key<Public<MlDsa44>> {
    fn alg(&self) -> SigningAlgorithm {
        MlDsa44::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify_with(self.held(), signing_input, signature)
    }
}

impl Verifier for Key<Public<MlDsa65>> {
    fn alg(&self) -> SigningAlgorithm {
        MlDsa65::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify_with(self.held(), signing_input, signature)
    }
}

impl Verifier for Key<Public<MlDsa87>> {
    fn alg(&self) -> SigningAlgorithm {
        MlDsa87::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify_with(self.held(), signing_input, signature)
    }
}

impl Sealed for Key<Public<MlDsa44>> {}

impl Sealed for Key<Public<MlDsa65>> {}

impl Sealed for Key<Public<MlDsa87>> {}
