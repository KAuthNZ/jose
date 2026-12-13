use crate::jwk::key::Jwk;

use crate::jwk::key::JwkHolds;

use crate::key::Public;

use crate::key::Secret;

use super::jwk_set::JwkSet;

use super::get_errors::GetErrors;

impl JwkSet<Public> {
    /// The key with this `kid`, its own copy, to bind to the algorithm the caller expects. Without
    /// a `kid`, as from a token that has none, only the key of a set of one: a key is never tried.
    ///
    /// ```
    /// use kauthnz_jose::jwa::Es256;
    ///
    /// use kauthnz_jose::jwk::JwkSet;
    ///
    /// // RFC 8037 A.2 and RFC 7517 A.1.
    /// let set = JwkSet::read_public(br#"{"keys": [
    ///     {"kty": "OKP", "crv": "Ed25519", "kid": "okp",
    ///         "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
    ///     {"kty": "EC", "crv": "P-256", "kid": "ec",
    ///         "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
    ///         "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}
    /// ]}"#)?;
    ///
    /// let key = set.get(Some("ec"))?.bind::<Es256>()?;
    ///
    /// assert_eq!(key.kid(), Some("ec"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn get(&self, kid: Option<&str>) -> Result<Jwk<Public>, GetErrors> {
        self.find(kid).cloned()
    }
}

impl JwkSet<Secret> {
    /// The key with this `kid`, taken out as from a published set, as a copy of its own wiped on
    /// drop: binding it consumes it, and the set keeps its secret for the next token.
    ///
    /// ```
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::jwk::JwkSet;
    ///
    /// // A secret and the one it replaces, each verifying the tokens signed with it.
    /// let set = JwkSet::read_secret(br#"{"keys": [
    ///     {"kty": "oct", "kid": "2026-12", "k": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"},
    ///     {"kty": "oct", "kid": "2026-11", "k": "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio"}
    /// ]}"#)?;
    ///
    /// let old = set.get(Some("2026-11"))?.bind::<Hs256>()?;
    ///
    /// let token = Jws::signer()
    ///     .compact()
    ///     .headers()
    ///     .kid("2026-11")
    ///     .payload("signed before the rotation")
    ///     .sign(old.key())?;
    ///
    /// let headers = Jws::verifier(&token).compact()?.headers();
    ///
    /// let jwk = set.get(headers.kid())?.bind::<Hs256>()?;
    ///
    /// headers.verify(jwk.key())?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn get(&self, kid: Option<&str>) -> Result<Jwk<Secret>, GetErrors> {
        self.find(kid).map(Jwk::duplicate)
    }
}

impl<M> JwkSet<M>
where
    M: JwkHolds,
{
    fn find(&self, kid: Option<&str>) -> Result<&Jwk<M>, GetErrors> {
        let key = match (kid, self.keys.as_slice()) {
            (Some(kid), keys) => keys
                .iter()
                .find(|key| key.kid() == Some(kid))
                .ok_or(GetErrors::UnknownKid)?,

            (None, [only]) => only,

            (None, _) => return Err(GetErrors::KidRequired),
        };

        Ok(key)
    }
}
