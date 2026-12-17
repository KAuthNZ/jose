use super::key::Key;

use super::holds::Holds;

use super::super::mode::Public;

use super::super::mode::Private;

use super::super::material::PublicSide;

impl<A> Key<Private<A>>
where
    Private<A>: Holds,
    Public<A>: Holds,
    <Private<A> as Holds>::Held: PublicSide<Public = <Public<A> as Holds>::Held>,
{
    /// The public key of this one, bound to the same algorithm. Its own: the private one is
    /// kept, and what is copied is public material, never a secret.
    pub fn public(&self) -> Key<Public<A>> {
        Key::from_held(self.held().public())
    }
}
