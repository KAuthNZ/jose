use crate::key::Key;

use crate::key::Public;

use crate::jwa::Ed25519;

use crate::jws::Verifier;

use crate::jws::VerifierErrors;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

use crate::jws::verification::sealed::Sealed;

use crate::jws::verification::constants::SMALL_ORDER;

/// Strict as with RustCrypto: 64 bytes (RFC 8032 §5.1.6), an `S` not below the order of the group
/// refused (§5.1.7), and `R` compared byte for byte with the canonical one the equation gives, all
/// three by aws-lc; and an `R` of small order refused by its encoding, which aws-lc does not do.
/// With a key of the subgroup of prime order, as every key read here is, the identity is the only
/// one of them the equation takes, and only the holder of the key can sign with it.
impl Verifier for Key<Public<Ed25519>> {
    fn alg(&self) -> SigningAlgorithm {
        Ed25519::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let signature =
            <&[u8; 64]>::try_from(signature).map_err(|_| VerifierErrors::InvalidSignature)?;

        if signature
            .first_chunk::<32>()
            .is_some_and(|r| SMALL_ORDER.contains(r))
        {
            return Err(VerifierErrors::InvalidSignature);
        }

        self.held()
            .aws_lc()
            .verify_sig(signing_input, signature)
            .map_err(|_| VerifierErrors::InvalidSignature)
    }
}

impl Sealed for Key<Public<Ed25519>> {}
