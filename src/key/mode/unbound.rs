/// No algorithm yet: the default of every mode, so `Public` alone is a key whose algorithm is not
/// known, as a JWK read without one. An algorithm is only ever named, never left implied by the
/// key.
pub enum Unbound {}
