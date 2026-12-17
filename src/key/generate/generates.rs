use super::super::Key;

use super::super::Holds;

use super::errors::GenerateErrors;

/// A mode bound to an algorithm whose key is made of randomness alone. Not RSA, whose size is
/// chosen.
///
/// `pub` in a module that can't be named from outside the crate, as `Holds`.
pub trait Generates: Holds + Sized {
    /// Through the door its mode has, as a key read: no default, so each one says which.
    fn generated() -> Result<Key<Self>, GenerateErrors>;
}
