use crate::header::HeaderBuilder;

use crate::header::ProtectedHeader;

use crate::header::targets::Sealed;

use crate::header::targets::HeaderTarget;

use super::compact_detached_signing::CompactDetachedSigning;

/// The header of a compact JWS whose payload travels apart: after it, the payload, and nothing
/// can be signed before it.
///
/// ```compile_fail,E0599
/// use kauthnz_jose::key::Key;
///
/// use kauthnz_jose::jws::Jws;
///
/// use kauthnz_jose::jwa::Hs256;
///
/// use kauthnz_jose::key::Secret;
///
/// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32]).unwrap();
///
/// let _ = Jws::signer().compact_detached().headers().kid("k1").sign(&key);
/// ```
pub struct ForCompactDetached(ProtectedHeader);

impl ForCompactDetached {
    pub(crate) fn new() -> Self {
        Self(ProtectedHeader::default())
    }
}

impl HeaderBuilder<ForCompactDetached> {
    pub fn payload<P>(self, payload: P) -> CompactDetachedSigning
    where
        P: Into<Vec<u8>>,
    {
        CompactDetachedSigning::new(self.into_target().0, payload.into())
    }
}

impl Sealed for ForCompactDetached {
    fn header_mut(&mut self) -> &mut ProtectedHeader {
        &mut self.0
    }
}

impl HeaderTarget for ForCompactDetached {}
