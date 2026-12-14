use crate::key::Key;

use crate::key::Public;

use crate::jwa::Ed25519;

use crate::jws::Verifier;

use ed25519_dalek::Signature;

use crate::jws::VerifierErrors;

use ed25519_dalek::Verifier as _;

use crate::jws::verification::sealed::Sealed;

use crate::jws::verification::constants::SMALL_ORDER;

/// Strict as the backend's `verify_strict`, without decompressing `R`: an `S` not below the order
/// of the group is refused (RFC 8032 §5.1.7), `R` is compared byte for byte with the canonical one
/// the equation gives, and an `R` of small order is refused by its encoding. With a key of the
/// subgroup of prime order, as every key read here is, the identity is the only one of them the
/// equation takes, and only the holder of the key can sign with it.
impl Verifier for Key<Public<Ed25519>> {
    type Alg = Ed25519;

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let signature =
            Signature::from_slice(signature).map_err(|_| VerifierErrors::InvalidSignature)?;

        if SMALL_ORDER.contains(signature.r_bytes()) {
            return Err(VerifierErrors::InvalidSignature);
        }

        self.held()
            .verifying_key()
            .verify(signing_input, &signature)
            .map_err(|_| VerifierErrors::InvalidSignature)
    }
}

impl Sealed for Key<Public<Ed25519>> {}
