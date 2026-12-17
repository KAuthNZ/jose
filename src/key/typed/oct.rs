use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use super::holds::Holds;

use super::super::mode::Secret;

use super::super::material::OctSecretKey;

/// The whole secret, as for every HS: whether it is long enough is judged with the algorithm.
impl Holds for Secret<Hs256> {
    type Held = OctSecretKey;
}

/// As for HS256.
impl Holds for Secret<Hs384> {
    type Held = OctSecretKey;
}

/// As for HS256.
impl Holds for Secret<Hs512> {
    type Held = OctSecretKey;
}
