use crate::jwa::SigningAlgorithm;

use super::signing_errors::SigningErrors;

/// A signature as long as `alg` makes them. RS* and PS*: as long as the modulus, which only the
/// key knows; anything but empty passes here.
pub(crate) fn check_signature_len(
    alg: SigningAlgorithm,
    signature: &[u8],
) -> Result<(), SigningErrors> {
    let fits = match alg.signature_len() {
        Some(len) => signature.len() == len,

        None => !signature.is_empty(),
    };

    if fits {
        Ok(())
    } else {
        Err(SigningErrors::SignatureLength)
    }
}
