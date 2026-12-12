use std::ops::Deref;

use std::time::Duration;

use serde::de::DeserializeOwned;

use crate::jwt::Jwt;

use crate::jwt::Claims;

use crate::jwt::Issuer;

use crate::jwt::Leeway;

use crate::jwt::Subject;

use crate::jws::Header;

use crate::jws::Verified;

use crate::jwt::Expected;

use crate::jwt::Audience;

use crate::jws::Verifier;

use crate::jws::TokenType;

use crate::jws::Unverified;

use crate::jws::Extensions;

use crate::jwt::JwtBuilder;

use crate::jws::ContentType;

use crate::jwt::NumericDate;

use crate::jwt::LeewayErrors;

use crate::jwt::ClaimsBuilder;

use crate::header::HeaderBuilder;

use crate::jws::UnverifiedCompact;

use crate::jws::HeaderRequirementErrors;

use crate::jwt::ClaimsExpectationErrors;

use super::verified_jwt::VerifiedJwt;

use super::jwt_read_errors::JwtReadErrors;

use super::jwt_verification_errors::JwtVerificationErrors;

/// The side of a JWT being opened: the token received, read at once and NOT authenticated, what
/// you expect of its claims, and the instant and the leeway its dates are judged with. A compact
/// JWS, as RFC 7519 §3 makes every signed JWT, and its payload read as a claims set.
#[derive(Debug)]
pub struct Verifying<'t> {
    compact: UnverifiedCompact<'t>,

    claims: Claims<Unverified>,

    expected: Claims<Expected>,

    /// Not a claim: what `exp` and `nbf` are judged at, or the clock of the system without it.
    at: Option<NumericDate>,

    /// Not a claim either: how long past `exp` and before `nbf` the token is still taken.
    leeway: Leeway,
}

impl Jwt {
    /// A JWT to verify, read at once: a compact JWS with its payload inside (RFC 7519 §1), and that
    /// payload a claims set. Nothing is authenticated yet; the key verifies last.
    ///
    /// ```
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jwt::Jwt;
    ///
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32])?;
    ///
    /// let token = Jws::signer()
    ///     .compact()
    ///     .headers()
    ///     .kid("2026-12")
    ///     .payload(r#"{"iss":"https://as.example"}"#)
    ///     .sign(&key)?;
    ///
    /// let claims = Jwt::verifier(&token)?.claims();
    ///
    /// // The issuer says whose keys, the `kid` which of them: both before any signature.
    /// assert_eq!(claims.iss().map(|iss| iss.as_str()), Some("https://as.example"));
    ///
    /// let headers = claims.headers();
    ///
    /// assert_eq!(headers.kid(), Some("2026-12"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verifier(token: &str) -> Result<JwtBuilder<Verifying<'_>>, JwtReadErrors> {
        let compact = UnverifiedCompact::read(token)?;

        let claims = Claims::read(compact.payload().as_bytes())?;

        Ok(JwtBuilder::new(Verifying {
            compact,
            claims,
            expected: Claims::<Expected>::new(),
            at: None,
            leeway: Leeway::default(),
        }))
    }
}

impl<'t> JwtBuilder<Verifying<'t>> {
    /// Its claims: to look at them as they came, NOT authenticated (`iss`), and to say what you
    /// expect of them. Then its header, last before the key, as the payload of a detached JWS
    /// comes before its own.
    pub fn claims(self) -> ClaimsBuilder<Verifying<'t>> {
        ClaimsBuilder::new(self.into_side())
    }

    /// Its header: to look at it, NOT authenticated (`kid`), and to require of it `typ`, `cty` and
    /// the extensions it may list.
    ///
    /// The setters of signing do not exist here, so nothing looks required that is never checked:
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jwt::Jwt;
    ///
    /// let _ = Jwt::verifier("").map(|jwt| jwt.headers().param("policy", "p"));
    /// ```
    pub fn headers(self) -> HeaderBuilder<Verifying<'t>> {
        HeaderBuilder::new(self.into_side())
    }
}

/// What you expect of the claims of the JWT, each set here and compared when it verifies.
impl<'t> ClaimsBuilder<Verifying<'t>> {
    /// The `iss` it must carry (RFC 7519 §4.1.1). Without it, a token that carries one is
    /// refused: who issued it is never left unchecked.
    pub fn issuer(mut self, issuer: Issuer) -> Self {
        self.target_mut().expected.issuer(issuer);

        self
    }

    /// The `sub` it must carry (RFC 7519 §4.1.2).
    pub fn subject(mut self, subject: Subject) -> Self {
        self.target_mut().expected.subject(subject);

        self
    }

    /// The names you are known by: its `aud` must hold one of them. Without it, a token that
    /// carries an `aud` is refused, since it can't be told it is for you (RFC 7519 §4.1.3).
    pub fn audience(mut self, audience: Audience) -> Self {
        self.target_mut().expected.audience(audience);

        self
    }

    /// The instant it must be valid at, `exp` and `nbf` (RFC 7519 §4.1.4, §4.1.5), instead of the
    /// clock of the system.
    pub fn at(mut self, now: NumericDate) -> Self {
        self.target_mut().at = Some(now);

        self
    }

    /// How long past its `exp` and before its `nbf` it is still taken, for the clock of who issued
    /// it and yours to differ: "some small leeway, usually no more than a few minutes, to account
    /// for clock skew" (RFC 7519 §4.1.4, §4.1.5). None without it.
    ///
    /// Whole seconds, as a NumericDate is, and five minutes at most: a fraction or more is refused,
    /// never truncated or lowered.
    pub fn leeway(mut self, leeway: Duration) -> Result<Self, LeewayErrors> {
        self.target_mut().leeway = Leeway::new(leeway)?;

        Ok(self)
    }

    /// Its header, last before the key.
    pub fn headers(self) -> HeaderBuilder<Verifying<'t>> {
        HeaderBuilder::new(self.into_target())
    }
}

/// The claims as they came, NOT authenticated: `&claims` is a `&Claims<Unverified>`, to choose the
/// key and whether to verify (`iss`), never to act on them.
impl<'t> Deref for ClaimsBuilder<Verifying<'t>> {
    type Target = Claims<Unverified>;

    fn deref(&self) -> &Claims<Unverified> {
        &self.target().claims
    }
}

/// The JOSE header of the JWT, the one of the JWS it is (RFC 7519 §5), and what you require of it,
/// each checked in its own step, before the key.
impl<'t> HeaderBuilder<Verifying<'t>> {
    /// As in [`UnverifiedCompact`]: the token must carry the `typ` of `T`, checked here.
    pub fn typ<T>(self) -> Result<Self, HeaderRequirementErrors>
    where
        T: TokenType,
    {
        self.target().compact.header().check_typ::<T>()?;

        Ok(self)
    }

    /// As `typ`, for the `cty` of `C` (RFC 7515 §4.1.10).
    pub fn cty<C>(self) -> Result<Self, HeaderRequirementErrors>
    where
        C: ContentType,
    {
        self.target().compact.header().check_cty::<C>()?;

        Ok(self)
    }

    /// As in [`UnverifiedCompact`]: the extensions of yours `crit` may list, checked here. A JWT
    /// may carry them: its JOSE header follows the rules of the JWS it is (RFC 7519 §5).
    pub fn extensions<E>(mut self) -> Result<Self, HeaderRequirementErrors>
    where
        E: Extensions,
    {
        self.target_mut().compact.header_mut().understand::<E>()?;

        Ok(self)
    }

    /// Every rule before the key, each after what it depends on: every extension in `crit`
    /// understood (RFC 7515 §4.1.11), the `alg` of the token the one of the type of the key
    /// (RFC 8725 §3.1), and the claims what you expected (RFC 7519 §4.1), `exp` and `nbf` with the
    /// leeway given and by the clock of the system unless an instant was given. Then the signature:
    /// a token any rule refuses costs no cryptography.
    ///
    /// ```
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jwt::Jwt;
    ///
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// use kauthnz_jose::jwt::Issuer;
    ///
    /// use kauthnz_jose::jwt::Audience;
    ///
    /// use kauthnz_jose::jws::TokenType;
    ///
    /// struct AccessToken;
    ///
    /// impl TokenType for AccessToken {
    ///     const TYP: &'static str = "at+jwt";
    /// }
    ///
    /// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32])?;
    ///
    /// let token = Jws::signer()
    ///     .compact()
    ///     .headers()
    ///     .typ::<AccessToken>()
    ///     .payload(r#"{"iss":"https://as.example","aud":"https://rs.example"}"#)
    ///     .sign(&key)?;
    ///
    /// let jwt = Jwt::verifier(&token)?
    ///     .claims()
    ///     .issuer(Issuer::new("https://as.example")?)
    ///     .audience(Audience::single("https://rs.example")?)
    ///     .headers()
    ///     .typ::<AccessToken>()?
    ///     .verify(&key)?;
    ///
    /// assert_eq!(jwt.claims().iss().map(|iss| iss.as_str()), Some("https://as.example"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verify<V>(self, key: &V) -> Result<VerifiedJwt, JwtVerificationErrors>
    where
        V: Verifier,
    {
        let (header, claims) = self.verify_reading(key, Ok)?;

        Ok(VerifiedJwt::new(header, claims.into_verified()))
    }

    /// As [`verify`](Self::verify), with the claims read as your own type `C`: the extra claims
    /// carry no type of their own (RFC 7519 §4.2, §4.3), so `C` says it, by the name of each
    /// member. After every other rule and before the signature, claims that do not fit `C` refuse
    /// the token, so a `C` only ever comes out of a token verified.
    ///
    /// ```
    /// use serde::Deserialize;
    ///
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jwt::Jwt;
    ///
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// use kauthnz_jose::jwt::Audience;
    ///
    /// #[derive(Deserialize)]
    /// struct AccessToken {
    ///     sub: String,
    ///
    ///     #[serde(rename = "companyId")]
    ///     company_id: String,
    /// }
    ///
    /// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32])?;
    ///
    /// let token = Jws::signer()
    ///     .compact()
    ///     .payload(r#"{"sub":"alice","aud":"https://rs.example","companyId":"acme-42"}"#)
    ///     .sign(&key)?;
    ///
    /// let jwt = Jwt::verifier(&token)?
    ///     .claims()
    ///     .audience(Audience::single("https://rs.example")?)
    ///     .headers()
    ///     .verify_as::<AccessToken>(&key)?;
    ///
    /// assert_eq!(jwt.claims().sub, "alice");
    ///
    /// assert_eq!(jwt.claims().company_id, "acme-42");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    // `impl Verifier` and not a named `V` with `where`, as everywhere else: the key's type then
    // takes no place in the turbofish, which names only `C`, `verify_as::<AccessToken>(&key)`.
    pub fn verify_as<C>(self, key: &impl Verifier) -> Result<VerifiedJwt<C>, JwtVerificationErrors>
    where
        C: DeserializeOwned,
    {
        let (header, claims) = self.verify_reading(key, Claims::read_as)?;

        Ok(VerifiedJwt::new(header, claims))
    }

    /// Every rule before the key, `read` the last of them, then the signature: the header it
    /// signed and what `read` took of the claims, given only once the signature is proven.
    fn verify_reading<V, R, F>(
        self,
        key: &V,
        read: F,
    ) -> Result<(Header<Verified>, R), JwtVerificationErrors>
    where
        V: Verifier,
        F: FnOnce(Claims<Unverified>) -> Result<R, ClaimsExpectationErrors>,
    {
        let Verifying {
            compact,
            claims,
            expected,
            at,
            leeway,
        } = self.into_target();

        compact.header().check_crit()?;

        compact.header().check_alg::<V>()?;

        claims.check(&expected)?;

        claims.check_dates(at, leeway)?;

        let read = read(claims)?;

        // crit and alg again inside, so the verify of the JWS stays the only way to its signature.
        let header = compact.verify(key)?.into_header();

        Ok((header, read))
    }
}

/// The header as it came, NOT authenticated: `&headers` is a `&Header<Unverified>`, to hand to
/// whatever chooses the key. `typ` and `cty` called on it are the requirements above, never the
/// getters.
impl<'t> Deref for HeaderBuilder<Verifying<'t>> {
    type Target = Header<Unverified>;

    fn deref(&self) -> &Header<Unverified> {
        self.target().compact.header()
    }
}
