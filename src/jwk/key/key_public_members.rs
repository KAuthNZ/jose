use crate::key::Key;

use crate::key::Holds;

use crate::jwk::mode::HoldsAlg;

use crate::jwk::key_types::Publishes;

use crate::jwk::key_types::PublicMembers;

/// What its material publishes: a bound key writes the same members it was read from. And, if its
/// type requires it, the `alg` it is bound to: the material of an AKP key doesn't say it, and its
/// thumbprint hashes it (RFC 9964 §6).
impl<M> Publishes for Key<M>
where
    M: Holds + HoldsAlg,
    M::Held: Publishes,
{
    fn public_members(&self) -> PublicMembers {
        let members = self.held().public_members();

        match M::ALG {
            Some(alg) if alg.kty().requires_alg() => members.with("alg", alg.name().to_owned()),

            _ => members,
        }
    }
}
