use crate::jwa::Algorithm;

use crate::key::Public;

use crate::key::Secret;

use crate::key::Private;

use crate::jwk::mode::KeyMode;

use crate::jwk::members::KeyAlg;

use crate::jwk::members::KeyMetadata;

use crate::jwk::key_types::KeyShape;

use crate::jwk::key_types::AnyPublicKey;

use crate::jwk::key_types::AnySecretKey;

use crate::jwk::key_types::AnyPrivateKey;

use super::errors::FitErrors;

use super::mode_operations::ModeOperations;

/// The algorithms one key may be used with, after its metadata: never empty. `alg`, `use` and
/// `key_ops` only narrow what the key itself allows, taken from the JWA registry, so a new
/// algorithm needs no rule here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidates(Vec<KeyAlg>);

impl Candidates {
    pub(in crate::jwk) fn of_public(
        key: &AnyPublicKey,
        metadata: &KeyMetadata,
    ) -> Result<Self, FitErrors> {
        Self::of::<Public>(key.shape(), metadata)
    }

    pub(in crate::jwk) fn of_private(
        key: &AnyPrivateKey,
        metadata: &KeyMetadata,
    ) -> Result<Self, FitErrors> {
        Self::of::<Private>(key.shape(), metadata)
    }

    pub(in crate::jwk) fn of_secret(
        key: &AnySecretKey,
        metadata: &KeyMetadata,
    ) -> Result<Self, FitErrors> {
        Self::of::<Secret>(key.shape(), metadata)
    }

    /// A key whose type requires `alg` and declares none is refused first. Then what the key
    /// allows: every algorithm that takes its `kty` and curve, that has a place in its mode, for
    /// a secret that its size reaches and for an AKP key that gives its public keys that length.
    /// Then `alg`, `use` and `key_ops` narrow it, each with its own error. Only for a mode read unbound: bound, the
    /// algorithm is its type and there is nothing left to narrow.
    pub(super) fn of<M>(shape: KeyShape, metadata: &KeyMetadata) -> Result<Self, FitErrors>
    where
        M: KeyMode + ModeOperations,
    {
        if shape.kty().requires_alg() && metadata.alg().is_none() {
            return Err(FitErrors::MissingAlg);
        }

        let (kty, crv) = (shape.kty(), shape.crv());

        let mut algs: Vec<KeyAlg> = Algorithm::all()
            .filter(|alg| alg.accepts(kty, crv))
            .map(KeyAlg::from)
            .filter(|alg| M::operations(*alg).is_some())
            .filter(|alg| {
                shape
                    .secret_len()
                    .is_none_or(|len| Self::secret_fits(*alg, len))
            })
            .filter(|alg| {
                shape
                    .public_len()
                    .is_none_or(|len| Self::public_fits(*alg, len))
            })
            .collect();

        if algs.is_empty() {
            return Err(FitErrors::NoAlgorithm);
        }

        if let Some(alg) = metadata.alg() {
            if !algs.contains(&alg) {
                return Err(FitErrors::AlgAndKey);
            }

            algs.retain(|candidate| *candidate == alg);
        }

        if let Some(key_use) = metadata.key_use() {
            algs.retain(|candidate| candidate.key_use() == key_use);

            if algs.is_empty() {
                return Err(FitErrors::UseAndKey);
            }
        }

        if let Some(key_ops) = metadata.key_ops() {
            algs.retain(|candidate| {
                M::operations(*candidate).is_some_and(|done| key_ops.fits(done))
            });

            if algs.is_empty() {
                return Err(FitErrors::KeyOpsAndKey);
            }
        }

        Ok(Self(algs))
    }

    /// Whether a symmetric key of `len` bytes is long enough for `alg` (RFC 7518 §3.2).
    fn secret_fits(alg: KeyAlg, len: usize) -> bool {
        match alg.algorithm() {
            Algorithm::Signing(alg) => alg.min_secret_len().is_some_and(|min| len >= min),

            // No JWE yet: the sizes A*KW, A*GCMKW, dir and PBES2 take are written with it.
            Algorithm::KeyManagement(_) => false,
        }
    }

    /// Whether a public key of `len` bytes is of the length `alg` gives its public keys (RFC 9964
    /// §5 for ML-DSA).
    fn public_fits(alg: KeyAlg, len: usize) -> bool {
        match alg.algorithm() {
            Algorithm::Signing(alg) => alg.public_key_len() == Some(len),

            Algorithm::KeyManagement(_) => false,
        }
    }

    pub(crate) fn contains(&self, alg: KeyAlg) -> bool {
        self.0.contains(&alg)
    }

    #[cfg(test)]
    pub(in crate::jwk) fn algs(&self) -> &[KeyAlg] {
        &self.0
    }
}
