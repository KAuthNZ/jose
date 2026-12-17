/// Lives apart from [`Verifier`](super::Verifier) because this module can't be named from outside
/// the crate: nobody else can add a verifier.
#[diagnostic::on_unimplemented(
    message = "`Verifier` is sealed: `{Self}` can't implement it",
    label = "only the keys of this crate verify",
    note = "a verifier of your own could accept any signature; to sign with a key held elsewhere, \
            implement `Signer`"
)]
pub trait Sealed {}
