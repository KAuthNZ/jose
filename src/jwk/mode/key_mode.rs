use crate::key::Public;

use crate::key::Secret;

use crate::key::Private;

use crate::key::Unbound;

use crate::key::ClosedSet;

/// How a JWK was read: [`Public`], [`Private`] or [`Secret`]. Each family says what a mode adds
/// to its material; this module knows none of them.
pub trait KeyMode: ClosedSet {}

/// Only unbound: a family reads material, not an algorithm.
impl KeyMode for Public<Unbound> {}

/// Only unbound, as for [`Public`].
impl KeyMode for Private<Unbound> {}

/// Only unbound, as for [`Public`].
impl KeyMode for Secret<Unbound> {}
