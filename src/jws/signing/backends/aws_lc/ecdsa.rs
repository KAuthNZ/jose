use crate::key::Key;

use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::jws::Signer;

use crate::key::Private;

use crate::jws::SignerErrors;

use crate::jwa::SigningAlgorithm;

use aws_lc_rs::rand::SystemRandom;

use crate::jwa::TypedSigningAlgorithm;

use aws_lc_rs::signature::EcdsaKeyPair;

/// `R‖S` as aws-lc signs it, each the size of the field. aws-lc draws `k` at random, mixed with a
/// hash of `d` and the input, so the same input gives another signature each time.
fn sign_with(key: &EcdsaKeyPair, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
    key.sign(&SystemRandom::new(), signing_input)
        .map(|signature| signature.as_ref().to_vec())
        .map_err(|_| SignerErrors::Backend)
}

/// P-256 and SHA-256 (RFC 7518 §3.4): `R‖S`, 32 bytes each.
impl Signer for Key<Private<Es256>> {
    fn alg(&self) -> SigningAlgorithm {
        Es256::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(self.held().aws_lc(), signing_input)
    }
}

/// P-384 and SHA-384 (RFC 7518 §3.4): `R‖S`, 48 bytes each.
impl Signer for Key<Private<Es384>> {
    fn alg(&self) -> SigningAlgorithm {
        Es384::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(self.held().aws_lc(), signing_input)
    }
}

/// P-521 and SHA-512 (RFC 7518 §3.4): `R‖S`, 66 bytes each, never shortened when they start with
/// zeros.
impl Signer for Key<Private<Es512>> {
    fn alg(&self) -> SigningAlgorithm {
        Es512::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(self.held().aws_lc(), signing_input)
    }
}
