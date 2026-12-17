use super::ordered_members::PublicMembers;

/// What a key publishes in its JWK: `kty` and the public members its family requires, in the
/// order of RFC 7638. Only where it has a public side: a secret publishes nothing.
///
/// `pub` in a module that can't be named from outside the crate, as `Holds`.
#[diagnostic::on_unimplemented(
    message = "this key has no public side",
    label = "no public key",
    note = "a secret has no public key to embed with `sign_embedding_jwk`, and no JWK Thumbprint \
            (RFC 7638)",
    note = "a signer of your own embeds no `jwk`: only the keys of this crate publish one"
)]
pub trait Publishes {
    fn public_members(&self) -> PublicMembers;
}
