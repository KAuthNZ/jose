use crate::key::Key;

use crate::key::Holds;

use crate::key::Public;

use crate::key::Secret;

use crate::key::Private;

use crate::key::Unbound;

use crate::key::ClosedSet;

use crate::jwk::key_types::AnyPublicKey;

use crate::jwk::key_types::AnySecretKey;

use crate::jwk::key_types::AnyPrivateKey;

use super::unbound_material::UnboundMaterial;

/// What a JWK of this mode keeps besides its `kid`: unbound, the material read and the
/// algorithms that may still take it; bound, the [`Key`] it became.
///
/// `pub` in a module that can't be named from outside the crate, as `ClosedSet`: a public
/// `Jwk<M>` is bounded by it, and nobody else says what a JWK holds.
pub trait JwkHolds: ClosedSet {
    type Held;
}

impl JwkHolds for Public<Unbound> {
    type Held = UnboundMaterial<AnyPublicKey>;
}

impl JwkHolds for Private<Unbound> {
    type Held = UnboundMaterial<AnyPrivateKey>;
}

impl JwkHolds for Secret<Unbound> {
    type Held = UnboundMaterial<AnySecretKey>;
}

impl<A> JwkHolds for Public<A>
where
    Public<A>: Holds,
{
    type Held = Key<Public<A>>;
}

impl<A> JwkHolds for Private<A>
where
    Private<A>: Holds,
{
    type Held = Key<Private<A>>;
}

impl<A> JwkHolds for Secret<A>
where
    Secret<A>: Holds,
{
    type Held = Key<Secret<A>>;
}
