use zeroize::Zeroizing;

use crate::base64url;

use super::errors::RsaErrors;

/// A public member as it came in the JWK, a Base64urlUInt (RFC 7518 §2).
pub(super) fn public(name: &'static str, encoded: &str) -> Result<Vec<u8>, RsaErrors> {
    let bytes = base64url::decode(encoded).map_err(|_| RsaErrors::InvalidEncoding(name))?;

    unsigned(name, &bytes)?;

    Ok(bytes)
}

/// A private member the same, into a buffer wiped on drop, also when the decoding fails halfway.
pub(super) fn secret(name: &'static str, encoded: &str) -> Result<Zeroizing<Vec<u8>>, RsaErrors> {
    let len =
        base64url::decoded_len(encoded.len()).map_err(|_| RsaErrors::InvalidEncoding(name))?;

    let mut bytes = Zeroizing::new(vec![0u8; len]);

    base64url::decode_into(encoded, &mut bytes).map_err(|_| RsaErrors::InvalidEncoding(name))?;

    unsigned(name, &bytes)?;

    Ok(bytes)
}

/// A Base64urlUInt that is not zero, since no member of an RSA key is, and with no leading zero
/// byte, so that one number has one encoding.
fn unsigned(name: &'static str, bytes: &[u8]) -> Result<(), RsaErrors> {
    match bytes.first() {
        Some(0) | None => Err(RsaErrors::InvalidInteger(name)),

        Some(_) => Ok(()),
    }
}
