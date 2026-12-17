use std::borrow::Cow;

use crate::jwk::thumbprint::Thumbprint;

/// What a `kid` may come from: given as it is, or made from the key it names, as
/// [`Thumbprint::of`]. The one door of [`JwkBuilder::set_kid`] and [`Jwk::with_kid`]: `T` is the
/// key being built, or what a JWK holds.
///
/// One impl per kind of string, not one over `Into<String>`: it would conflict with the one over
/// a function (E0119).
///
/// `pub` in a module that can't be named from outside the crate, as `HoldsAlg`: a public builder
/// and a public JWK are bound by it, and nobody else says what a `kid` may come from.
///
/// [`JwkBuilder::set_kid`]: crate::jwk::JwkBuilder::set_kid
/// [`Jwk::with_kid`]: crate::jwk::Jwk::with_kid
pub trait KidOf<T> {
    fn kid_of(self, key: &T) -> String;
}

impl<T> KidOf<T> for &str {
    fn kid_of(self, _key: &T) -> String {
        self.to_owned()
    }
}

impl<T> KidOf<T> for String {
    fn kid_of(self, _key: &T) -> String {
        self
    }
}

impl<T> KidOf<T> for &String {
    fn kid_of(self, _key: &T) -> String {
        self.clone()
    }
}

impl<T> KidOf<T> for Box<str> {
    fn kid_of(self, _key: &T) -> String {
        self.into_string()
    }
}

impl<T> KidOf<T> for Cow<'_, str> {
    fn kid_of(self, _key: &T) -> String {
        self.into_owned()
    }
}

/// Only a thumbprint: what makes a `kid` from the key is the key's own, not any string.
impl<T, F> KidOf<T> for F
where
    F: FnOnce(&T) -> Thumbprint,
{
    fn kid_of(self, key: &T) -> String {
        self(key).to_string()
    }
}
