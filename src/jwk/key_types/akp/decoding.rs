use crate::base64url;

use zeroize::Zeroizing;

use super::errors::AkpErrors;

/// `pub` as it came in the JWK: unpadded, canonical base64url, of any length. Which algorithms
/// a key of that length is for is fit's.
pub(super) fn public(public: &str) -> Result<Vec<u8>, AkpErrors> {
    base64url::decode(public).map_err(|_| AkpErrors::InvalidEncoding("pub"))
}

/// `priv` the same, decoded into a buffer wiped on drop.
pub(super) fn private(private: &str) -> Result<Zeroizing<Vec<u8>>, AkpErrors> {
    let len =
        base64url::decoded_len(private.len()).map_err(|_| AkpErrors::InvalidEncoding("priv"))?;

    let mut bytes = Zeroizing::new(vec![0u8; len]);

    base64url::decode_into(private, &mut bytes).map_err(|_| AkpErrors::InvalidEncoding("priv"))?;

    Ok(bytes)
}
