use crate::key::Holds;

use super::errors::BindErrors;

/// A mode bound to an algorithm: what it takes from the material read unbound. Only the pairs
/// that exist implement it, so `bind` to any other does not compile.
///
/// `pub` in a module that can't be named from outside the crate, as `Holds`.
#[diagnostic::on_unimplemented(
    message = "a JWK can't be bound as `{Self}`: its mode and the algorithm don't go together",
    label = "not an algorithm of this mode",
    note = "a public or private JWK binds to an asymmetric algorithm: RS*, PS*, ES256, ES384, \
            ES512, Ed25519 or ML-DSA",
    note = "a secret JWK binds to HS256, HS384 or HS512",
    note = "ES256K and Ed448 are not implemented, and ML-DSA needs the `ml-dsa` feature"
)]
pub trait Bound: Holds {
    type From;

    /// `MaterialAndCandidates` where the material is not of the algorithm: never, once
    /// `Candidates` took it. Where the algorithm is what reads the material, as for AKP, why it
    /// could not be read for it.
    fn take(material: Self::From) -> Result<Self::Held, BindErrors>;
}
