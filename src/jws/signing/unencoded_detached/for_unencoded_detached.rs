use crate::header::HeaderBuilder;

use crate::header::ProtectedHeader;

use crate::header::targets::Sealed;

use crate::header::targets::HeaderTarget;

use super::unencoded_detached_signing::UnencodedDetachedSigning;

/// The header of a compact JWS whose payload is signed as it is and travels apart: after it, the
/// payload, and nothing can be signed before it. `b64` and its `crit` entry are not set here: the
/// serialization puts them.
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
/// let _ = Jws::signer().unencoded_detached().headers().kid("k1").sign(&key);
/// ```
pub struct ForUnencodedDetached(ProtectedHeader);

impl ForUnencodedDetached {
    pub(crate) fn new() -> Self {
        Self(ProtectedHeader::default())
    }
}

impl HeaderBuilder<ForUnencodedDetached> {
    pub fn payload<P>(self, payload: P) -> UnencodedDetachedSigning
    where
        P: Into<Vec<u8>>,
    {
        UnencodedDetachedSigning::new(self.into_target().0, payload.into())
    }
}

impl Sealed for ForUnencodedDetached {
    fn header_mut(&mut self) -> &mut ProtectedHeader {
        &mut self.0
    }
}

impl HeaderTarget for ForUnencodedDetached {}
