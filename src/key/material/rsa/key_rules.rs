use super::roca;

use super::errors::RsaKeyErrors;

use super::constants::PUBLIC_EXPONENT;

use super::constants::MAX_MODULUS_BITS;

use super::constants::MIN_MODULUS_BITS;

/// `n` from 2048 to 4096 bits and odd, as every RSA modulus is, and not one of RSALib, which
/// ROCA recovers.
pub(super) fn modulus(n: &[u8]) -> Result<(), RsaKeyErrors> {
    let n = trimmed(n);

    // Refused before counting, whatever the length.
    if n.len() > MAX_MODULUS_BITS / 8 {
        return Err(RsaKeyErrors::TooLong);
    }

    let (Some((first, rest)), Some(last)) = (n.split_first(), n.last()) else {
        return Err(RsaKeyErrors::TooShort);
    };

    // Checked: with a 32-bit usize the count could wrap into the range.
    let bits = rest
        .len()
        .checked_mul(8)
        .and_then(|bits| bits.checked_add(8 - first.leading_zeros() as usize))
        .ok_or(RsaKeyErrors::TooLong)?;

    if bits < MIN_MODULUS_BITS {
        return Err(RsaKeyErrors::TooShort);
    }

    if bits > MAX_MODULUS_BITS {
        return Err(RsaKeyErrors::TooLong);
    }

    if last % 2 == 0 {
        return Err(RsaKeyErrors::EvenModulus);
    }

    if roca::made_by_rsalib(n) {
        return Err(RsaKeyErrors::RocaFingerprint);
    }

    Ok(())
}

/// `e` is 65537.
pub(super) fn public_exponent(e: &[u8]) -> Result<(), RsaKeyErrors> {
    if trimmed(e) == PUBLIC_EXPONENT {
        Ok(())
    } else {
        Err(RsaKeyErrors::UnsupportedExponent)
    }
}

/// The number without its leading zero bytes: whether a format may write them, as DER does
/// before a high bit, is the format's rule, not the key's.
fn trimmed(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());

    bytes.get(start..).unwrap_or_default()
}
