use crate::jws::Header;

use crate::jws::Payload;

use crate::jws::Verified;

/// A JWS whose signature your key checked: the header and the payload are the ones it signed.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedJws {
    header: Header<Verified>,

    payload: Payload<Verified>,
}

impl VerifiedJws {
    pub(crate) fn new(header: Header<Verified>, payload: Payload<Verified>) -> Self {
        Self { header, payload }
    }

    pub fn header(&self) -> &Header<Verified> {
        &self.header
    }

    /// Exactly the bytes that were signed.
    pub fn payload(&self) -> &Payload<Verified> {
        &self.payload
    }

    pub fn into_payload(self) -> Payload<Verified> {
        self.payload
    }

    /// For a JWT, whose payload is already read as its claims.
    pub(crate) fn into_header(self) -> Header<Verified> {
        self.header
    }
}
