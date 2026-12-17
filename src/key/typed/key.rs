use std::fmt;

use super::holds::Holds;

use super::super::mode::Asymmetric;

use super::super::material::Duplicate;

/// A key bound to an algorithm, whatever it was written in: what signs and verifies.
/// `Key<Private<Es256>>` signs ES256, `Key<Public<Es256>>` verifies it, `Key<Secret<Hs256>>` does
/// both. It has no `kid`: that is a member of the JWK it may come in.
///
/// Without `Debug` where its material has none: a private or secret one is never printed.
///
/// Always bound: a key whose algorithm is not known is a JWK read without one, not a `Key`.
///
/// ```compile_fail,E0277
/// use kauthnz_jose::key::Key;
///
/// use kauthnz_jose::key::Public;
///
/// let unbound: Option<Key<Public>> = None;
/// ```
pub struct Key<M>
where
    M: Holds,
{
    /// Built whole only in this folder: by `from_held` for a key pair, by the door of a secret.
    pub(super) held: M::Held,
}

impl<M> Key<M>
where
    M: Holds + Asymmetric,
{
    /// Material already judged for this mode, by whatever read or generated it: its type says
    /// all the algorithm asks. Not a secret, whose length it doesn't, so it goes through
    /// [`Key::from_secret`].
    pub(crate) fn from_held(held: M::Held) -> Self {
        Self { held }
    }
}

impl<M> Key<M>
where
    M: Holds,
{
    pub(crate) fn held(&self) -> &M::Held {
        &self.held
    }
}

/// Only where its material is public: a secret is copied by [`Key::duplicate`].
impl<M> Clone for Key<M>
where
    M: Holds,
    M::Held: Clone,
{
    fn clone(&self) -> Self {
        Self {
            held: self.held.clone(),
        }
    }
}

impl<M> Key<M>
where
    M: Holds,
    M::Held: Duplicate,
{
    /// A copy of a private or secret key, asked for by name: nothing copies one without saying
    /// so. Each copy is wiped on drop, as the original is.
    pub fn duplicate(&self) -> Self {
        Self {
            held: self.held.duplicate(),
        }
    }
}

/// The same copy, for what holds a `Key` and is copied by name too, as a JWK.
impl<M> Duplicate for Key<M>
where
    M: Holds,
    M::Held: Duplicate,
{
    fn duplicate(&self) -> Self {
        Key::duplicate(self)
    }
}

impl<M> PartialEq for Key<M>
where
    M: Holds,
    M::Held: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.held == other.held
    }
}

impl<M> Eq for Key<M>
where
    M: Holds,
    M::Held: Eq,
{
}

impl<M> fmt::Debug for Key<M>
where
    M: Holds,
    M::Held: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").field("held", &self.held).finish()
    }
}
