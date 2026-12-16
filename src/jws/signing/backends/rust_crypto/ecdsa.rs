use crate::key::Key;

use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::jws::Signer;

use crate::key::Private;

use crate::jws::SignerErrors;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

use p256::ecdsa::signature::Signer as _;

/// P-256 and SHA-256 (RFC 7518 §3.4): `R‖S`, 32 bytes each. The hash is the one the backend
/// pairs with the curve; `k` comes from RFC 6979, so the same input gives the same signature.
impl Signer for Key<Private<Es256>> {
    fn alg(&self) -> SigningAlgorithm {
        Es256::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let signature: p256::ecdsa::Signature = self
            .held()
            .signing_key()
            .try_sign(signing_input)
            .map_err(|_| SignerErrors::Backend)?;

        Ok(signature.to_bytes().to_vec())
    }
}

/// P-384 and SHA-384 (RFC 7518 §3.4): `R‖S`, 48 bytes each. As [`Es256`], `k` from RFC 6979.
impl Signer for Key<Private<Es384>> {
    fn alg(&self) -> SigningAlgorithm {
        Es384::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let signature: p384::ecdsa::Signature = self
            .held()
            .signing_key()
            .try_sign(signing_input)
            .map_err(|_| SignerErrors::Backend)?;

        Ok(signature.to_bytes().to_vec())
    }
}

/// P-521 and SHA-512 (RFC 7518 §3.4): `R‖S`, 66 bytes each, never shortened when they start with
/// zeros. As [`Es256`], `k` from RFC 6979.
impl Signer for Key<Private<Es512>> {
    fn alg(&self) -> SigningAlgorithm {
        Es512::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let signature: p521::ecdsa::Signature = self
            .held()
            .signing_key()
            .try_sign(signing_input)
            .map_err(|_| SignerErrors::Backend)?;

        Ok(signature.to_bytes().to_vec())
    }
}
