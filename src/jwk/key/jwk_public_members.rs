use crate::key::Key;

use crate::key::Holds;

use crate::key::Private;

use crate::jwk::key_types::Publishes;

use crate::jwk::key_types::PublicMembers;

use super::jwk::Jwk;

/// What its key publishes: the `jwk` a header carries when it signs embedding it (RFC 7515
/// §4.1.3), with its `kid` in the header beside it.
impl<A> Publishes for Jwk<Private<A>>
where
    Private<A>: Holds,
    Key<Private<A>>: Publishes,
{
    fn public_members(&self) -> PublicMembers {
        self.key().public_members()
    }
}
