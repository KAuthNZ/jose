/// A compact JWS whose payload is signed as it is and travels apart, `header..signature` with
/// `"b64": false` in the header (RFC 7797). Only a name for what the `String` holds.
pub type UnencodedDetachedJws = String;
