use crate::key::material::RsaPublicKey;

use crate::key::material::RsaPrivateKey;

use super::decoding;

use crate::key::material::RsaPrivateComponents;

use super::rsa_private_key_members::RsaPrivateKeyMembers;

use super::super::classification::ClassificationErrors;

/// The public key in `n` and `e` as they came in the JWK (RFC 7518 §6.3.1).
pub(in crate::jwk) fn read_public(n: &str, e: &str) -> Result<RsaPublicKey, ClassificationErrors> {
    let n = decoding::public("n", n)?;

    let e = decoding::public("e", e)?;

    Ok(RsaPublicKey::from_components(&n, &e)?)
}

/// The private key in every member of the JWK (RFC 7518 §6.3.2): each decoded first, then the
/// key judged.
pub(in crate::jwk) fn read_private(
    members: RsaPrivateKeyMembers<'_>,
) -> Result<RsaPrivateKey, ClassificationErrors> {
    let n = decoding::public("n", members.n)?;

    let e = decoding::public("e", members.e)?;

    let d = decoding::secret("d", members.d)?;

    let p = decoding::secret("p", members.p)?;

    let q = decoding::secret("q", members.q)?;

    let dp = decoding::secret("dp", members.dp)?;

    let dq = decoding::secret("dq", members.dq)?;

    let qi = decoding::secret("qi", members.qi)?;

    Ok(RsaPrivateKey::from_components(RsaPrivateComponents {
        n: &n,
        e: &e,
        d: &d,
        p: &p,
        q: &q,
        dp: &dp,
        dq: &dq,
        qi: &qi,
    })?)
}
