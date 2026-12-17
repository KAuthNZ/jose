use rsa::Pss;

use sha2::Sha256;

use sha2::Sha384;

use sha2::Sha512;

use crate::key::Key;

use rsa::Pkcs1v15Sign;

use sha2::Digest as _;

use crate::jwa::Rs256;

use crate::jwa::Rs384;

use crate::jwa::Rs512;

use crate::jwa::Ps256;

use crate::jwa::Ps384;

use crate::jwa::Ps512;

use crate::key::Public;

use crate::jws::Verifier;

use crate::jws::VerifierErrors;

use rsa::traits::SignatureScheme;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

use crate::key::material::RsaPublicKey;

use crate::jws::verification::sealed::Sealed;

/// `signature` over `hashed`, padded by `padding`. The backend refuses a signature not exactly as
/// long as `n` (RFC 8017 §8.1.2 and §8.2.2, step 1) and an integer not below `n` (§5.2.2, step 1):
/// a zero added or dropped at the start, or `n` added, would be one more form of the same one.
fn verify_with<S>(
    key: &RsaPublicKey,
    padding: S,
    hashed: &[u8],
    signature: &[u8],
) -> Result<(), VerifierErrors>
where
    S: SignatureScheme,
{
    key.public_key()
        .verify(padding, hashed, signature)
        .map_err(|_| VerifierErrors::InvalidSignature)
}

/// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 §3.3). The encoded message is checked whole, byte by
/// byte, its DigestInfo never parsed: nothing can hide after the hash.
impl Verifier for Key<Public<Rs256>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs256::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let hashed = Sha256::digest(signing_input);

        verify_with(
            self.held(),
            Pkcs1v15Sign::new::<Sha256>(),
            &hashed,
            signature,
        )
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-384 (RFC 7518 §3.3), as [`Rs256`].
impl Verifier for Key<Public<Rs384>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs384::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let hashed = Sha384::digest(signing_input);

        verify_with(
            self.held(),
            Pkcs1v15Sign::new::<Sha384>(),
            &hashed,
            signature,
        )
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-512 (RFC 7518 §3.3), as [`Rs256`].
impl Verifier for Key<Public<Rs512>> {
    fn alg(&self) -> SigningAlgorithm {
        Rs512::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let hashed = Sha512::digest(signing_input);

        verify_with(
            self.held(),
            Pkcs1v15Sign::new::<Sha512>(),
            &hashed,
            signature,
        )
    }
}

/// RSASSA-PSS with SHA-256, MGF1 with SHA-256, and a salt as long as the hash (RFC 7518 §3.5): a
/// salt of any other length is refused, never looked for.
impl Verifier for Key<Public<Ps256>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps256::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let hashed = Sha256::digest(signing_input);

        verify_with(self.held(), Pss::<Sha256>::new(), &hashed, signature)
    }
}

/// RSASSA-PSS with SHA-384, as [`Ps256`].
impl Verifier for Key<Public<Ps384>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps384::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let hashed = Sha384::digest(signing_input);

        verify_with(self.held(), Pss::<Sha384>::new(), &hashed, signature)
    }
}

/// RSASSA-PSS with SHA-512, as [`Ps256`].
impl Verifier for Key<Public<Ps512>> {
    fn alg(&self) -> SigningAlgorithm {
        Ps512::ALG
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        let hashed = Sha512::digest(signing_input);

        verify_with(self.held(), Pss::<Sha512>::new(), &hashed, signature)
    }
}

impl Sealed for Key<Public<Rs256>> {}

impl Sealed for Key<Public<Rs384>> {}

impl Sealed for Key<Public<Rs512>> {}

impl Sealed for Key<Public<Ps256>> {}

impl Sealed for Key<Public<Ps384>> {}

impl Sealed for Key<Public<Ps512>> {}
