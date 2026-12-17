/// The smallest modulus, in bits (RFC 7518 §3.3, §3.5).
pub(super) const MIN_MODULUS_BITS: usize = 2048;

/// The largest modulus, in bits: above it, verifying is a denial of service (CVE-2023-29409).
pub(super) const MAX_MODULUS_BITS: usize = 4096;

/// The generator of the primes of the RSALib of Infineon, whose keys ROCA recovers
/// (CVE-2017-15361): each prime is `k·M + 65537^a mod M`, `M` the product of the first primes.
pub(super) const ROCA_GENERATOR: usize = 65537;

/// The primes of `M` from 3 to 701, in every key of RSALib of 1984 bits or more, so in every one
/// this crate takes (Nemec et al., CCS 2017, Table 1). Over all of them, a modulus of any other
/// source shows the fingerprint once in 2^167.
pub(super) const ROCA_PRIMES: [usize; 125] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193,
    197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
    311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547,
    557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659,
    661, 673, 677, 683, 691, 701,
];

/// The only public exponent taken, 65537 (`AQAB`): no `e = 3`, the exponent of the forgeries
/// of Bleichenbacher 2006 against verifiers that parse the padding.
pub(super) const PUBLIC_EXPONENT: [u8; 3] = [0x01, 0x00, 0x01];
