use zeroize::Zeroizing;

use crate::base64url;

use super::errors::OctErrors;

use crate::key::material::OctSecretKey;

use super::super::classification::ClassificationErrors;

/// The secret in `k` as it came in the JWK (RFC 7518 §6.4.1), decoded into a buffer wiped on
/// drop, also when the decoding fails halfway.
pub(in crate::jwk) fn read_secret(k: &str) -> Result<OctSecretKey, ClassificationErrors> {
    let len = base64url::decoded_len(k.len()).map_err(|_| OctErrors::InvalidEncoding)?;

    let mut bytes = Zeroizing::new(vec![0u8; len]);

    base64url::decode_into(k, &mut bytes).map_err(|_| OctErrors::InvalidEncoding)?;

    Ok(OctSecretKey::from_bytes(bytes)?)
}
