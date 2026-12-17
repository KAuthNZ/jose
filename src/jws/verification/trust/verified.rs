/// What came in a token whose JWS signature is proven by the key (RFC 7515 §5.2). Decrypting proves
/// no signer, so nothing only decrypted is ever this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verified {}
