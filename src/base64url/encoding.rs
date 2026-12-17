use base64ct::Encoding;

use zeroize::Zeroizing;

use base64ct::Base64UrlUnpadded;

/// Exact length of the unpadded base64url encoding of `input_len` bytes. `const` so it can size
/// a stack buffer.
pub(crate) const fn encoded_len(input_len: usize) -> usize {
    input_len / 3 * 4 + (input_len % 3 * 4).div_ceil(3)
}

/// Constant time with respect to the contents. The `String` is not wiped when dropped: for a
/// secret, encode into a buffer you zeroize.
pub(crate) fn encode(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// For a secret: through a buffer wiped on drop, into a `String` wiped on drop that is written
/// once at the capacity it was made with, so no buffer that grew is freed with a copy. `None`
/// when the encoder refuses.
pub(crate) fn encode_secret(bytes: &[u8]) -> Option<Zeroizing<String>> {
    // The length of base64ct, checked: 0 when it overflows, a buffer that `encode` refuses.
    let len = Base64UrlUnpadded::encoded_len(bytes);

    let mut buffer = Zeroizing::new(vec![0u8; len]);

    let encoded = Base64UrlUnpadded::encode(bytes, &mut buffer).ok()?;

    let mut secret = Zeroizing::new(String::with_capacity(len));

    secret.push_str(encoded);

    Some(secret)
}
