use crate::base64url;

use crate::key::material::RsaPrivateKey;

use super::super::private_members::Exports;

use super::super::public_members::Publishes;

use super::super::private_members::PrivateMembers;

/// The members of its public key and `d`, `p`, `q`, `dp`, `dq` and `qi` in the fewest octets: all
/// of them, as RFC 7518 §6.3.2 asks of a producer that writes any. `None` if one is missing, as
/// of a key of more than two primes, whose `oth` is not written.
impl Exports for RsaPrivateKey {
    fn private_members(&self) -> Option<PrivateMembers> {
        let d = base64url::encode_secret(&self.d())?;

        let p = base64url::encode_secret(&self.p()?)?;

        let q = base64url::encode_secret(&self.q()?)?;

        let dp = base64url::encode_secret(&self.dp()?)?;

        let dq = base64url::encode_secret(&self.dq()?)?;

        let qi = base64url::encode_secret(&self.qi()?)?;

        Some(
            PrivateMembers::of(self.public_members())
                .with("d", d)
                .with("p", p)
                .with("q", q)
                .with("dp", dp)
                .with("dq", dq)
                .with("qi", qi),
        )
    }
}
