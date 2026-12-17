use zeroize::Zeroizing;

use crate::base64url;

use super::errors::OkpErrors;

/// `x` as it came in the JWK: unpadded, canonical base64url of exactly the 32 bytes of the point.
pub(super) fn x(x: &str) -> Result<[u8; 32], OkpErrors> {
    let bytes = base64url::decode(x).map_err(|_| OkpErrors::InvalidEncoding("x"))?;

    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| OkpErrors::InvalidLength("x"))
}

/// `d` the same, the seed decoded into a buffer wiped on drop. Any 32 bytes are a seed (RFC 8032
/// §5.1.5): there is no invalid one.
pub(super) fn d(d: &str) -> Result<Zeroizing<[u8; 32]>, OkpErrors> {
    let len = base64url::decoded_len(d.len()).map_err(|_| OkpErrors::InvalidEncoding("d"))?;

    let mut bytes = Zeroizing::new(vec![0u8; len]);

    base64url::decode_into(d, &mut bytes).map_err(|_| OkpErrors::InvalidEncoding("d"))?;

    let source =
        <&[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| OkpErrors::InvalidLength("d"))?;

    // Copied into its own wiped buffer, never by value: a `[u8; 32]` moved out would leave a copy
    // of the seed behind.
    let mut seed = Zeroizing::new([0u8; 32]);

    seed.copy_from_slice(source);

    Ok(seed)
}
