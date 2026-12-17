use crate::jwk::fit::Candidates;

use crate::jwk::members::KeyAlg;

use crate::key::material::Duplicate;

use crate::jwk::key_types::KeyShape;

use crate::jwk::key_types::Publishes;

use crate::jwk::key_types::AnyPublicKey;

use crate::jwk::key_types::PublicMembers;

use crate::jwk::key_types::AnyPrivateKey;

/// A key read and judged, bound to no algorithm yet: its material, the algorithms that may still
/// take it and the `alg` it declared, if any, to be bound to it by its own word. Its `use` is not
/// kept: it said all it had to when it narrowed them.
///
/// `pub` for the same reason as [`JwkHolds`](super::JwkHolds). `Debug`, `Clone` and `PartialEq`
/// only where the material has them, as a public key: a secret has none, and `Duplicate` copies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnboundMaterial<K> {
    pub(in crate::jwk) alg: Option<KeyAlg>,

    pub(in crate::jwk) material: K,

    pub(in crate::jwk) candidates: Candidates,
}

impl<K> UnboundMaterial<K> {
    fn with_declared(
        members: PublicMembers,
        shape: KeyShape,
        alg: Option<KeyAlg>,
    ) -> PublicMembers {
        match alg {
            Some(alg) if shape.kty().requires_alg() => {
                members.with("alg", alg.algorithm().name().to_owned())
            }

            _ => members,
        }
    }
}

impl<K> Duplicate for UnboundMaterial<K>
where
    K: Duplicate,
{
    fn duplicate(&self) -> Self {
        Self {
            material: self.material.duplicate(),
            candidates: self.candidates.clone(),
            alg: self.alg,
        }
    }
}

/// What its material publishes and, if its type requires it, the `alg` it declared: the bytes of
/// an AKP key don't say their algorithm, and its thumbprint hashes it (RFC 9964 §6). Fit already
/// checked that one is there and of the length of the key. The candidates are not part of the
/// key.
impl Publishes for UnboundMaterial<AnyPublicKey> {
    fn public_members(&self) -> PublicMembers {
        Self::with_declared(
            self.material.public_members(),
            self.material.shape(),
            self.alg,
        )
    }
}

/// The same, for its public key.
impl Publishes for UnboundMaterial<AnyPrivateKey> {
    fn public_members(&self) -> PublicMembers {
        Self::with_declared(
            self.material.public_members(),
            self.material.shape(),
            self.alg,
        )
    }
}
