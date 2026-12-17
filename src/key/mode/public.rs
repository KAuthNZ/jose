use core::marker::PhantomData;

use core::convert::Infallible;

use super::unbound::Unbound;

use super::closed_set::ClosedSet;

use super::asymmetric::Asymmetric;

/// A key with its public side only: it has nowhere to keep a secret. `A` is the algorithm it is
/// bound to, [`Unbound`] until it is.
///
/// `Infallible` has no value, so neither has this: a mode is only ever a type.
pub struct Public<A = Unbound>(PhantomData<A>, Infallible);

impl<A> ClosedSet for Public<A> {}

impl<A> Asymmetric for Public<A> {}
