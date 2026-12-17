use crate::key::Key;

use crate::key::Holds;

use zeroize::Zeroizing;

use crate::jwk::mode::HoldsAlg;

use crate::jwk::key_types::Exports;

use crate::jwk::key_types::PrivateMembers;

/// What its material exports, so only a private or secret key: the material of a public one
/// exports nothing. And, if its type requires it, the `alg` it is bound to, as it publishes it.
impl<M> Exports for Key<M>
where
    M: Holds + HoldsAlg,
    M::Held: Exports,
{
    fn private_members(&self) -> Option<PrivateMembers> {
        let members = self.held().private_members()?;

        Some(match M::ALG {
            Some(alg) if alg.kty().requires_alg() => {
                members.with("alg", Zeroizing::new(alg.name().to_owned()))
            }

            _ => members,
        })
    }
}
