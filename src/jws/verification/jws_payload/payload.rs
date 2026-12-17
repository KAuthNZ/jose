use std::marker::PhantomData;

use crate::base64url;

use crate::jws::Verified;

use crate::jws::Unverified;

use crate::base64url::Base64DecodingErrors;

/// The payload of a JWS (RFC 7515 §2): any sequence of octets, never assumed text. `S` is what is
/// known of it: [`Unverified`] as it came inside the token, decoded, NOT authenticated, read to
/// decide whether to verify and with which key (`iss`, `aud`), never to act on it; [`Verified`]
/// once the signature over it is proven, exactly the bytes that were signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload<S> {
    bytes: Vec<u8>,

    state: PhantomData<S>,
}

impl Payload<Unverified> {
    /// The payload segment as it came, canonical base64url.
    pub(crate) fn read(encoded: &str) -> Result<Self, Base64DecodingErrors> {
        base64url::decode(encoded).map(|bytes| Self {
            bytes,
            state: PhantomData,
        })
    }

    /// Only once the signature over it is proven.
    pub(crate) fn into_verified(self) -> Payload<Verified> {
        Payload {
            bytes: self.bytes,
            state: PhantomData,
        }
    }
}

impl Payload<Verified> {
    /// Out of the type that says they were signed: from here on, only bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl<S> Payload<S> {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
