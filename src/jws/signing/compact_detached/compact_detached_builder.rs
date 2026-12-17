use crate::header::HeaderBuilder;

use crate::header::ProtectedHeader;

use super::for_compact_detached::ForCompactDetached;

use super::compact_detached_signing::CompactDetachedSigning;

/// A compact JWS whose payload travels apart being made: the header next, or the payload with
/// only `alg` in the header.
pub struct CompactDetachedBuilder(());

impl CompactDetachedBuilder {
    pub(crate) fn new() -> Self {
        Self(())
    }

    pub fn headers(self) -> HeaderBuilder<ForCompactDetached> {
        HeaderBuilder::new(ForCompactDetached::new())
    }

    pub fn payload<P>(self, payload: P) -> CompactDetachedSigning
    where
        P: Into<Vec<u8>>,
    {
        CompactDetachedSigning::new(ProtectedHeader::default(), payload.into())
    }
}
