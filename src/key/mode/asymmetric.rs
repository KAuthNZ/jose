use super::closed_set::ClosedSet;

/// The two halves of a key pair: [`Public`](super::Public) and [`Private`](super::Private), not
/// a [`Secret`](super::Secret). The type of its material already says all an algorithm asks of
/// it (the curve, the size), so it needs no other door.
///
/// `pub` in a module that can't be named from outside the crate, as `ClosedSet`.
pub trait Asymmetric: ClosedSet {}
