use super::super::mode::ClosedSet;

/// The material a mode bound to an algorithm keeps: `Public<Es256>` a point of P-256,
/// `Private<Ed25519>` an Ed25519 key pair. Only the pairs that exist implement it, so a
/// [`Key`](super::Key) of any other does not compile.
///
/// `pub` in a module that can't be named from outside the crate, as `ClosedSet`: a public
/// `Key<M>` is bounded by it, and nobody else says what a mode holds.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a key: a key needs a mode and an algorithm that go together",
    label = "no key has this mode and algorithm",
    note = "`Public` and `Private` take an asymmetric algorithm: RS*, PS*, ES256, ES384, ES512, \
            Ed25519 or ML-DSA",
    note = "`Secret` takes HS256, HS384 or HS512",
    note = "a `Key` always has an algorithm: a JWK read without one is bound with `bind` or \
            `bind_expected`",
    note = "ES256K and Ed448 are not implemented, and ML-DSA needs the `ml-dsa` feature"
)]
pub trait Holds: ClosedSet {
    type Held;
}
