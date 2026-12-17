use crate::header::HeaderBuilder;

use crate::header::ProtectedHeader;

use super::for_compact::ForCompact;

use super::compact_signing::CompactSigning;

/// A compact JWS being made: the header next, or the payload with only `alg` in the header.
pub struct CompactBuilder(());

impl CompactBuilder {
    pub(crate) fn new() -> Self {
        Self(())
    }

    pub fn headers(self) -> HeaderBuilder<ForCompact> {
        HeaderBuilder::new(ForCompact::new())
    }

    pub fn payload<P>(self, payload: P) -> CompactSigning
    where
        P: Into<Vec<u8>>,
    {
        CompactSigning::new(ProtectedHeader::default(), payload.into())
    }
}
