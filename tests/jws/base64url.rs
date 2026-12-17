use std::error::Error;

use base64ct::Encoding;

use base64ct::Base64UrlUnpadded;

/// Unpadded, as JWS writes every segment (RFC 7515 §2).
pub(super) fn encode(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

pub(super) fn decode(text: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(Base64UrlUnpadded::decode_vec(text)?)
}
