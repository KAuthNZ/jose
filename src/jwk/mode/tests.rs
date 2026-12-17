use super::*;

use crate::key::Public;

use crate::key::Secret;

use crate::key::Private;

use crate::jwa::Es256;

use crate::jwa::Hs256;

use crate::jwa::Ed25519;

use crate::jwa::SigningAlgorithm;

#[test]
fn a_bound_mode_holds_the_alg_it_was_bound_to() {
    assert_eq!(
        <Public<Es256> as HoldsAlg>::ALG,
        Some(SigningAlgorithm::Es256)
    );

    assert_eq!(
        <Private<Ed25519> as HoldsAlg>::ALG,
        Some(SigningAlgorithm::Ed25519)
    );

    assert_eq!(
        <Secret<Hs256> as HoldsAlg>::ALG,
        Some(SigningAlgorithm::Hs256)
    );
}
