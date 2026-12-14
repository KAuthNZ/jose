use crate::key::Key;

use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::key::Private;

use super::signer::Signer;

use super::signer_errors::SignerErrors;

use p256::ecdsa::signature::Signer as _;

/// P-256 and SHA-256 (RFC 7518 §3.4): `R‖S`, 32 bytes each. The hash is the one the backend
/// pairs with the curve; `k` comes from RFC 6979, so the same input gives the same signature.
impl Signer for Key<Private<Es256>> {
    type Alg = Es256;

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
    type Alg = Es384;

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
    type Alg = Es512;

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let signature: p521::ecdsa::Signature = self
            .held()
            .signing_key()
            .try_sign(signing_input)
            .map_err(|_| SignerErrors::Backend)?;

        Ok(signature.to_bytes().to_vec())
    }
}
