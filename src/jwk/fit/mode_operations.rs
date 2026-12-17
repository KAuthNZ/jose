use crate::key::Public;

use crate::key::Secret;

use crate::key::Private;

use crate::key::ClosedSet;

use crate::jwk::members::KeyOp;

use crate::jwk::members::KeyAlg;

/// What a key of this mode does under an algorithm, `None` where the mode has no place under it.
/// Of the mode alone, read or bound: bound, the algorithm given is the one of its type. Here and
/// not in `mode/`, which says what a mode is and holds, not what it does.
///
/// `pub` in a module that can't be named from outside the crate, as `ClosedSet`: a public
/// builder is bounded by it.
pub trait ModeOperations: ClosedSet {
    fn operations(alg: KeyAlg) -> Option<&'static [KeyOp]>;
}

impl<A> ModeOperations for Public<A> {
    fn operations(alg: KeyAlg) -> Option<&'static [KeyOp]> {
        alg.public_operations()
    }
}

/// A private key holds its public side too: it does both.
impl<A> ModeOperations for Private<A> {
    fn operations(alg: KeyAlg) -> Option<&'static [KeyOp]> {
        Some(alg.operations())
    }
}

/// One key for both sides.
impl<A> ModeOperations for Secret<A> {
    fn operations(alg: KeyAlg) -> Option<&'static [KeyOp]> {
        Some(alg.operations())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alg(name: &str) -> KeyAlg {
        KeyAlg::read(name).unwrap()
    }

    fn names(ops: Option<&'static [KeyOp]>) -> Option<Vec<&'static str>> {
        ops.map(|ops| ops.iter().map(|op| op.name()).collect())
    }

    #[test]
    fn a_public_key_does_only_what_the_public_side_does() {
        assert_eq!(
            names(<Public>::operations(alg("ES256"))),
            Some(vec!["verify"])
        );

        assert_eq!(
            names(<Public>::operations(alg("RSA-OAEP"))),
            Some(vec!["encrypt", "wrapKey"])
        );
    }

    #[test]
    fn a_public_key_has_no_place_under_a_symmetric_algorithm() {
        for name in ["HS256", "A256KW", "dir"] {
            assert_eq!(<Public>::operations(alg(name)), None, "{name}");
        }
    }

    #[test]
    fn a_key_agreement_public_key_does_nothing_of_its_own() {
        assert_eq!(names(<Public>::operations(alg("ECDH-ES"))), Some(vec![]));
    }

    #[test]
    fn a_private_and_a_secret_key_do_everything_the_algorithm_does() {
        assert_eq!(
            names(<Private>::operations(alg("ES256"))),
            Some(vec!["sign", "verify"])
        );

        assert_eq!(
            names(<Secret>::operations(alg("HS256"))),
            Some(vec!["sign", "verify"])
        );
    }
}
