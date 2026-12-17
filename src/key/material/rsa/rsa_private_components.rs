/// Every integer of an RSA private key (RFC 8017 §3.2), the modulus and the public exponent
/// included, each big endian. Named fields, so that no two of them can be swapped by position.
pub(crate) struct RsaPrivateComponents<'a> {
    pub(crate) n: &'a [u8],

    pub(crate) e: &'a [u8],

    pub(crate) d: &'a [u8],

    pub(crate) p: &'a [u8],

    pub(crate) q: &'a [u8],

    pub(crate) dp: &'a [u8],

    pub(crate) dq: &'a [u8],

    pub(crate) qi: &'a [u8],
}
