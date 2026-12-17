use std::collections::BTreeMap;

use crate::jwa::Algorithm;

use crate::json::Member;

use crate::json::write_members;

use crate::jwk::mode::HoldsAlg;

use crate::jwk::members::KeyAlg;

use crate::jwk::key_types::Publishes;

use super::jwk::Jwk;

use super::jwk_holds::JwkHolds;

impl<M> Jwk<M>
where
    M: JwkHolds + HoldsAlg,
    M::Held: Publishes,
{
    /// The JWK of its public key, to publish: the public members of its family, its `kid` and,
    /// if it is bound, the `alg` it is bound to and the `use` of that algorithm, both from its
    /// type, and its `key_ops` on the public side. Of a private key too, without what makes it
    /// private: what is written is what it publishes, never a secret member.
    ///
    /// `use` because a set with signing and encryption keys needs it on every key (OpenID Connect
    /// Discovery §3). `key_ops` with it only where it was declared: RFC 7517 §4.3 says they
    /// SHOULD NOT come together, but both are judged against the algorithm, so they never
    /// contradict. An unbound key has no `alg`, no `use` and no `key_ops`, whatever it declared:
    /// without an algorithm there is no public side to write them on. In the order of the names,
    /// without whitespace.
    ///
    /// ```
    /// use kauthnz_jose::jwa::Ed25519;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// // RFC 8037 A.1.
    /// let signer = Jwk::read_private(br#"{"kty": "OKP", "crv": "Ed25519", "kid": "2026-11",
    ///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    ///     "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#)?
    ///     .bind::<Ed25519>()?;
    ///
    /// assert_eq!(
    ///     signer.to_public_json(),
    ///     r#"{"alg":"Ed25519","crv":"Ed25519","kid":"2026-11","kty":"OKP","use":"sig","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// Not of a secret: it has no public side.
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// let secret = Jwk::read_secret(br#"{"kty": "oct",
    ///     "k": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}"#)?;
    ///
    /// let json = secret.to_public_json();
    /// # Ok::<(), kauthnz_jose::jwk::JwkErrors>(())
    /// ```
    pub fn to_public_json(&self) -> String {
        let public = self.held.public_members();

        let mut members: BTreeMap<&str, Member<'_>> = public
            .iter()
            .map(|(name, value)| (name, Member::Text(value)))
            .collect();

        if let Some(kid) = &self.kid {
            members.insert("kid", Member::Text(kid.as_str()));
        }

        if let Some(alg) = M::ALG {
            let bound = KeyAlg::from(Algorithm::Signing(alg));

            members.insert("alg", Member::Text(alg.name()));

            members.insert("use", Member::Text(bound.key_use().name()));

            if let Some(ops) = &self.key_ops
                && let Some(done) = bound.public_operations()
            {
                let names = ops
                    .public_side(done)
                    .ops()
                    .iter()
                    .map(|op| op.name())
                    .collect();

                members.insert("key_ops", Member::List(names));
            }
        }

        write_members(&members)
    }
}
