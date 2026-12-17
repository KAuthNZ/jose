use crate::jwa::Ed25519;

use super::holds::Holds;

use super::super::mode::Public;

use super::super::mode::Private;

use super::super::material::Ed25519PublicKey;

use super::super::material::Ed25519PrivateKey;

impl Holds for Public<Ed25519> {
    type Held = Ed25519PublicKey;
}

impl Holds for Private<Ed25519> {
    type Held = Ed25519PrivateKey;
}
