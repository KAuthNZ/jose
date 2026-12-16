use crate::key::Key;

use crate::jws::Signer;

use crate::jwa::Ed25519;

use crate::key::Private;

use crate::jws::SignerErrors;

use ed25519_dalek::Signer as _;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

/// Ed25519 as RFC 8032 §5.1.6 signs: deterministic, the same input always gives the same
/// signature.
impl Signer for Key<Private<Ed25519>> {
    fn alg(&self) -> SigningAlgorithm {
        Ed25519::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let signature = self
            .held()
            .signing_key()
            .try_sign(signing_input)
            .map_err(|_| SignerErrors::Backend)?;

        Ok(signature.to_bytes().to_vec())
    }
}
