use super::jwk::Jwk;

use zeroize::Zeroizing;

use crate::jwa::Algorithm;

use crate::json::WipedMember;

use crate::jwk::mode::HoldsAlg;

use std::collections::BTreeMap;

use super::jwk_holds::JwkHolds;

use crate::jwk::members::KeyAlg;

use crate::json::JsonWriteErrors;

use crate::jwk::key_types::Exports;

use crate::json::write_wiped_members;

use super::export_errors::ExportErrors;

impl<M> Jwk<M>
where
    M: JwkHolds + HoldsAlg,
    M::Held: Exports,
{
    /// The JWK of the key with its secret, to keep it where keys are kept: what
    /// [`to_public_json`](Self::to_public_json) writes, the private members of its family, and
    /// `key_ops` as it was declared, not its public side. In the order of the names, without
    /// whitespace, written once into a buffer wiped on drop.
    ///
    /// It takes the key: what was the key is now this JSON, the one place left with the secret.
    /// To keep the key too, export a [`duplicate`](Self::duplicate). Here the secret leaves the
    /// key: keeping it encrypted at rest is for whoever stores it.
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
    /// let json = signer.into_private_json()?;
    ///
    /// assert_eq!(
    ///     json.as_str(),
    ///     r#"{"alg":"Ed25519","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","kid":"2026-11","kty":"OKP","use":"sig","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// Not of a public key: it has no secret.
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jwa::Ed25519;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// // RFC 8037 A.2.
    /// let verifier = Jwk::read_public(br#"{"kty": "OKP", "crv": "Ed25519",
    ///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#)?
    ///     .bind::<Ed25519>()?;
    ///
    /// let json = verifier.into_private_json();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// Not of an unbound one: what it is, is not known enough to write it.
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// // RFC 8037 A.1.
    /// let unbound = Jwk::read_private(br#"{"kty": "OKP", "crv": "Ed25519",
    ///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    ///     "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#)?;
    ///
    /// let json = unbound.into_private_json();
    /// # Ok::<(), kauthnz_jose::jwk::JwkErrors>(())
    /// ```
    pub fn into_private_json(self) -> Result<Zeroizing<String>, ExportErrors> {
        let private = self.held.private_members().ok_or(ExportErrors::Members)?;

        let mut members: BTreeMap<&str, WipedMember<'_>> = private
            .iter()
            .map(|(name, value)| (name, WipedMember::Plain(value)))
            .collect();

        if let Some(kid) = &self.kid {
            members.insert("kid", WipedMember::Text(kid.as_str()));
        }

        if let Some(alg) = M::ALG {
            let bound = KeyAlg::from(Algorithm::Signing(alg));

            members.insert("alg", WipedMember::Text(alg.name()));

            members.insert("use", WipedMember::Text(bound.key_use().name()));

            if let Some(ops) = &self.key_ops {
                let names = ops.ops().iter().map(|op| op.name()).collect();

                members.insert("key_ops", WipedMember::List(names));
            }
        }

        write_wiped_members(&members).map_err(|error| match error {
            JsonWriteErrors::TooLong => ExportErrors::TooLong,

            JsonWriteErrors::NotPlain => ExportErrors::NotPlain,
        })
    }
}
