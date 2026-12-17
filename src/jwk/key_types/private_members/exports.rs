use super::ordered_members::PrivateMembers;

/// What a key exports in its private JWK: `kty`, the public members of its family and the
/// private ones (RFC 8037 §2, RFC 7518 §6.2.2, §6.3.2, §6.4). `None` when one can't be written.
/// Only of a key whose algorithm is known: one unbound is not known enough to be exported.
///
/// `pub` in a module that can't be named from outside the crate, as `Publishes`.
pub trait Exports {
    fn private_members(&self) -> Option<PrivateMembers>;
}
