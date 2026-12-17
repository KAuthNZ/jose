use std::iter;

use super::constants::ROCA_PRIMES;

use super::constants::ROCA_GENERATOR;

/// Whether `n` was made by the RSALib of Infineon, whose keys ROCA recovers (CVE-2017-15361): its
/// primes are `k·M + 65537^a mod M`, so modulo each prime of `M` the modulus is a power of 65537.
/// Read in whatever time it takes: `n` is public.
pub(super) fn made_by_rsalib(n: &[u8]) -> bool {
    ROCA_PRIMES.iter().all(|&prime| {
        let residue = n
            .iter()
            .fold(0, |rest, &byte| (rest * 256 + usize::from(byte)) % prime);

        iter::successors(Some(1), |power| Some(power * ROCA_GENERATOR % prime))
            .take(prime)
            .any(|power| power == residue)
    })
}
