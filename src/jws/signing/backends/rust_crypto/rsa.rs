use rsa::Pss;

use sha2::Sha256;

use sha2::Sha384;

use sha2::Sha512;

use crate::key::Key;

use rsa::Pkcs1v15Sign;

use sha2::Digest as _;

use getrandom::SysRng;

use crate::jwa::Rs256;

use crate::jwa::Rs384;

use crate::jwa::Rs512;

use crate::jwa::Ps256;

use crate::jwa::Ps384;

use crate::jwa::Ps512;

use crate::jws::Signer;

use crate::key::Private;

use crate::jws::SignerErrors;

use rsa::traits::SignatureScheme;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

use crate::key::material::RsaPrivateKey;

/// The private operation over `hashed`, padded by `padding`, blinded with randomness from the
/// operating system: for PKCS#1 v1.5 the backend blinds only when it is given some.
fn sign_with<S>(key: &RsaPrivateKey, padding: S, hashed: &[u8]) -> Result<Vec<u8>, SignerErrors>
where
    S: SignatureScheme,
{
    key.private_key()
        .sign_with_rng(&mut SysRng, padding, hashed)
        .map_err(|error| match error {
            rsa::Error::Rng => SignerErrors::Rng,

            _ => SignerErrors::Backend,
        })
}

/// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 §3.3).
impl Signer for Key<Private<Rs256>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs256::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let hashed = Sha256::digest(signing_input);

        sign_with(self.held(), Pkcs1v15Sign::new::<Sha256>(), &hashed)
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-384 (RFC 7518 §3.3).
impl Signer for Key<Private<Rs384>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs384::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let hashed = Sha384::digest(signing_input);

        sign_with(self.held(), Pkcs1v15Sign::new::<Sha384>(), &hashed)
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-512 (RFC 7518 §3.3).
impl Signer for Key<Private<Rs512>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs512::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let hashed = Sha512::digest(signing_input);

        sign_with(self.held(), Pkcs1v15Sign::new::<Sha512>(), &hashed)
    }
}

/// RSASSA-PSS with SHA-256, MGF1 with SHA-256, and a salt as long as the hash (RFC 7518 §3.5):
/// a new one each time, so the same input never gives the same signature.
impl Signer for Key<Private<Ps256>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps256::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let hashed = Sha256::digest(signing_input);

        sign_with(self.held(), Pss::<Sha256>::new(), &hashed)
    }
}

/// RSASSA-PSS with SHA-384, as [`Ps256`].
impl Signer for Key<Private<Ps384>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps384::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let hashed = Sha384::digest(signing_input);

        sign_with(self.held(), Pss::<Sha384>::new(), &hashed)
    }
}

/// RSASSA-PSS with SHA-512, as [`Ps256`].
impl Signer for Key<Private<Ps512>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps512::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let hashed = Sha512::digest(signing_input);

        sign_with(self.held(), Pss::<Sha512>::new(), &hashed)
    }
}
