use crate::header::HeaderBuilder;

use crate::header::ProtectedHeader;

use super::for_unencoded_detached::ForUnencodedDetached;

use super::unencoded_detached_signing::UnencodedDetachedSigning;

/// A compact JWS whose payload is signed as it is and travels apart being made: the header next,
/// or the payload with only `alg` and `b64` in the header.
pub struct UnencodedDetachedBuilder(());

impl UnencodedDetachedBuilder {
    pub(crate) fn new() -> Self {
        Self(())
    }

    pub fn headers(self) -> HeaderBuilder<ForUnencodedDetached> {
        HeaderBuilder::new(ForUnencodedDetached::new())
    }

    pub fn payload<P>(self, payload: P) -> UnencodedDetachedSigning
    where
        P: Into<Vec<u8>>,
    {
        UnencodedDetachedSigning::new(ProtectedHeader::default(), payload.into())
    }
}
