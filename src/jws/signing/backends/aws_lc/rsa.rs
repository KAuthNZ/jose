use crate::key::Key;

use crate::jwa::Rs256;

use crate::jwa::Rs384;

use crate::jwa::Rs512;

use crate::jwa::Ps256;

use crate::jwa::Ps384;

use crate::jwa::Ps512;

use crate::jws::Signer;

use crate::key::Private;

use crate::jws::SignerErrors;

use crate::jwa::SigningAlgorithm;

use aws_lc_rs::rand::SystemRandom;

use aws_lc_rs::signature::RsaEncoding;

use crate::jwa::TypedSigningAlgorithm;

use crate::key::material::RsaPrivateKey;

/// The private operation of aws-lc over `signing_input`, padded by `padding`, which hashes it
/// too. aws-lc blinds every private operation of a key it holds, with randomness of its own, and
/// checks the result with `e` before giving it.
fn sign_with(
    key: &RsaPrivateKey,
    padding: &'static dyn RsaEncoding,
    signing_input: &[u8],
) -> Result<Vec<u8>, SignerErrors> {
    let key = key.aws_lc();

    let mut signature = vec![0; key.public_modulus_len()];

    key.sign(padding, &SystemRandom::new(), signing_input, &mut signature)
        .map_err(|_| SignerErrors::Backend)?;

    Ok(signature)
}

/// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 §3.3).
impl Signer for Key<Private<Rs256>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs256::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(
            self.held(),
            &aws_lc_rs::signature::RSA_PKCS1_SHA256,
            signing_input,
        )
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-384 (RFC 7518 §3.3).
impl Signer for Key<Private<Rs384>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs384::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(
            self.held(),
            &aws_lc_rs::signature::RSA_PKCS1_SHA384,
            signing_input,
        )
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-512 (RFC 7518 §3.3).
impl Signer for Key<Private<Rs512>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs512::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(
            self.held(),
            &aws_lc_rs::signature::RSA_PKCS1_SHA512,
            signing_input,
        )
    }
}

/// RSASSA-PSS with SHA-256, MGF1 with SHA-256, and a salt as long as the hash (RFC 7518 §3.5):
/// a new one each time, so the same input never gives the same signature.
impl Signer for Key<Private<Ps256>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps256::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(
            self.held(),
            &aws_lc_rs::signature::RSA_PSS_SHA256,
            signing_input,
        )
    }
}

/// RSASSA-PSS with SHA-384, as [`Ps256`].
impl Signer for Key<Private<Ps384>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps384::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(
            self.held(),
            &aws_lc_rs::signature::RSA_PSS_SHA384,
            signing_input,
        )
    }
}

/// RSASSA-PSS with SHA-512, as [`Ps256`].
impl Signer for Key<Private<Ps512>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps512::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(
            self.held(),
            &aws_lc_rs::signature::RSA_PSS_SHA512,
            signing_input,
        )
    }
}
