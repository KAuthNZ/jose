use crate::key::Key;

use crate::jws::Signer;

use crate::jwa::Ed25519;

use crate::key::Private;

use crate::jws::SignerErrors;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

/// Ed25519 as RFC 8032 §5.1.6 signs: deterministic, the same input always gives the same
/// signature.
impl Signer for Key<Private<Ed25519>> {
    fn alg(&self) -> SigningAlgorithm {
        Ed25519::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        self.held()
            .aws_lc()
            .try_sign(signing_input)
            .map(|signature| signature.as_ref().to_vec())
            .map_err(|_| SignerErrors::Backend)
    }
}
