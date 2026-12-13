use std::borrow::Cow;

use std::time::Duration;

use serde_json::Value;

use crate::jwt::Jwt;

use crate::jws::Signer;

use crate::jwk::Publishes;

use crate::jwt::JwtId;

use crate::jwt::Delay;

use crate::jwt::Claims;

use crate::jwt::Issuer;

use crate::jwt::Subject;

use crate::jwt::Lifetime;

use crate::jwt::Audience;

use crate::jwt::Unsigned;

use crate::jws::CompactJws;

use crate::jwt::JwtBuilder;

use crate::jwt::NumericDate;

use crate::jwt::ClaimsBuilder;

use crate::jws::CompactSigning;

use crate::header::HeaderBuilder;

use crate::jwt::JwtSigningErrors;

use crate::jwt::ExtraClaimErrors;

use crate::header::ProtectedHeader;

use crate::header::targets::Sealed;

use crate::header::targets::HeaderTarget;

/// The side of a JWT being made: nothing exists yet, all of it is yours to decide. Its header,
/// then its claims.
#[derive(Debug)]
pub struct Signing {
    header: ProtectedHeader,

    claims: Claims<Unsigned>,
}

impl Jwt {
    /// A JWT to sign. Always a compact JWS (RFC 7519 §1), so there is no serialization to choose:
    /// the header first, then the claims, and the key signs last.
    pub fn signer() -> JwtBuilder<Signing> {
        JwtBuilder::new(Signing {
            header: ProtectedHeader::default(),
            claims: Claims::<Unsigned>::new(),
        })
    }
}

impl JwtBuilder<Signing> {
    /// Its JOSE header (RFC 7519 §5): the parameters of a JWS, the `alg` the one of the key.
    pub fn headers(self) -> HeaderBuilder<Signing> {
        HeaderBuilder::new(self.into_side())
    }

    /// Its claims, with nothing of yours in the header: only the `alg` of the key.
    pub fn claims(self) -> ClaimsBuilder<Signing> {
        ClaimsBuilder::new(self.into_side())
    }
}

impl HeaderBuilder<Signing> {
    /// Its claims, after the header: a JWT says something, so nothing is signed before them.
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jwt::Jwt;
    ///
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32]).unwrap();
    ///
    /// let _ = Jwt::signer().headers().kid("k1").sign(&key);
    /// ```
    pub fn claims(self) -> ClaimsBuilder<Signing> {
        ClaimsBuilder::new(self.into_target())
    }
}

/// What the JWT says (RFC 7519 §4): each registered claim with its own type, valid when built, and
/// the extra ones checked as each is set. Then the key signs.
impl ClaimsBuilder<Signing> {
    /// `iss` (RFC 7519 §4.1.1).
    pub fn issuer(mut self, issuer: Issuer) -> Self {
        self.target_mut().claims.issuer(issuer);

        self
    }

    /// `sub` (RFC 7519 §4.1.2).
    pub fn subject(mut self, subject: Subject) -> Self {
        self.target_mut().claims.subject(subject);

        self
    }

    /// `aud` (RFC 7519 §4.1.3), in the form given: [`Audience::single`] as a string,
    /// [`Audience::many`] as an array, even of one.
    pub fn audience(mut self, audience: Audience) -> Self {
        self.target_mut().claims.audience(audience);

        self
    }

    /// `exp` (RFC 7519 §4.1.4): valid only before it. The last of this and
    /// [`expires_in`](Self::expires_in) sets it.
    pub fn expiration_time(mut self, exp: NumericDate) -> Self {
        self.target_mut().claims.expiration_time(exp);

        self
    }

    /// `exp` as how long the token is valid: `lifetime` after it starts to be (RFC 7519 §4.1.4,
    /// §4.1.5, §4.1.6), at its `nbf` if one was set before this, or else at its `iat`, the one set
    /// before this or else the clock of the system, read here once and kept as its `iat`. An `nbf`
    /// or an `iat` set after this does not move the `exp`. The last of this and
    /// [`expiration_time`](Self::expiration_time) sets it.
    ///
    /// Whole seconds, as a NumericDate is, and never zero, a token never valid: a fraction or zero
    /// is refused, never truncated, and an `exp` after 9999 too.
    pub fn expires_in(mut self, lifetime: Duration) -> Result<Self, JwtSigningErrors> {
        let lifetime = Lifetime::new(lifetime)?;

        let claims = &mut self.target_mut().claims;

        let start = match claims.nbf() {
            Some(nbf) => nbf,

            None => Self::issued_at_or_now(claims)?,
        };

        claims.expiration_time(lifetime.after(start).map_err(JwtSigningErrors::Exp)?);

        Ok(self)
    }

    /// `nbf` (RFC 7519 §4.1.5): valid from it on. The last of this and
    /// [`not_before_in`](Self::not_before_in) sets it.
    pub fn not_before(mut self, nbf: NumericDate) -> Self {
        self.target_mut().claims.not_before(nbf);

        self
    }

    /// `nbf` as how long after its `iat` the token starts to be valid (RFC 7519 §4.1.5, §4.1.6),
    /// the `iat` set before this or else the clock of the system, read here once and kept as its
    /// `iat`. An `iat` set after this does not move the `nbf`. The last of this and
    /// [`not_before`](Self::not_before) sets it.
    ///
    /// Whole seconds, as a NumericDate is: a fraction is refused, never truncated, and an `nbf`
    /// after 9999 too. Zero is the `iat` itself: a token valid as soon as it is issued, its `nbf`
    /// there for whoever asks for one, from the same reading of the clock.
    pub fn not_before_in(mut self, delay: Duration) -> Result<Self, JwtSigningErrors> {
        let delay = Delay::new(delay)?;

        let claims = &mut self.target_mut().claims;

        let iat = Self::issued_at_or_now(claims)?;

        claims.not_before(delay.after(iat).map_err(JwtSigningErrors::Nbf)?);

        Ok(self)
    }

    /// `iat` (RFC 7519 §4.1.6). Without it, the clock of the system, read once when it is signed or
    /// by [`expires_in`](Self::expires_in) or [`not_before_in`](Self::not_before_in).
    pub fn issued_at(mut self, iat: NumericDate) -> Self {
        self.target_mut().claims.issued_at(iat);

        self
    }

    /// `jti` (RFC 7519 §4.1.7): one per token, so the same one can be refused twice.
    pub fn jwt_id(mut self, jti: JwtId) -> Self {
        self.target_mut().claims.jwt_id(jti);

        self
    }

    /// A claim of yours, checked here: a name not empty, visible ASCII, none of RFC 7519 §4.1 and
    /// not set before, and a value not `null` nor nested deeper than this crate reads back. The
    /// name is yours, so an error says it.
    pub fn extra<V>(mut self, name: &'static str, value: V) -> Result<Self, ExtraClaimErrors>
    where
        V: Into<Value>,
    {
        self.target_mut()
            .claims
            .add_extra(Cow::Borrowed(name), value.into())?;

        Ok(self)
    }

    /// As [`extra`](Self::extra), with a name made at run time: it may have come from outside, so
    /// an error never repeats it.
    pub fn extra_dynamic<N, V>(mut self, name: N, value: V) -> Result<Self, ExtraClaimErrors>
    where
        N: Into<String>,
        V: Into<Value>,
    {
        self.target_mut()
            .claims
            .add_extra(Cow::Owned(name.into()), value.into())?;

        Ok(self)
    }

    /// The claims set as the payload of a compact JWS, the key signing it with its own `alg`
    /// (RFC 7519 §7.1). Its `iat` is the one it has, given or kept by
    /// [`expires_in`](Self::expires_in) or [`not_before_in`](Self::not_before_in), or else the clock
    /// of the system read here, once (RFC 7519 §4.1.6). One whose `nbf` is not before its `exp`
    /// would never be valid (RFC 7519 §4.1.4, §4.1.5), and is refused whichever setters set them.
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use kauthnz_jose::key::Key;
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
    /// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32])?;
    ///
    /// let token = Jwt::signer()
    ///     .headers()
    ///     .kid("2026-12")
    ///     .claims()
    ///     .issuer(Issuer::new("https://as.example")?)
    ///     .audience(Audience::single("https://rs.example")?)
    ///     .expires_in(Duration::from_secs(3600))?
    ///     .extra("scope", "read write")?
    ///     .sign(&key)?;
    ///
    /// let jwt = Jwt::verifier(&token)?
    ///     .claims()
    ///     .issuer(Issuer::new("https://as.example")?)
    ///     .audience(Audience::single("https://rs.example")?)
    ///     .headers()
    ///     .verify(&key)?;
    ///
    /// assert_eq!(jwt.claims().extra()["scope"], "read write");
    ///
    /// // No `iat` was given: the clock of the system, read once, and `exp` an hour after it.
    /// let iat = jwt.claims().iat().map(|iat| iat.as_secs());
    ///
    /// assert_eq!(jwt.claims().exp().map(|exp| exp.as_secs()), iat.map(|iat| iat + 3600));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn sign<S>(self, key: &S) -> Result<CompactJws, JwtSigningErrors>
    where
        S: Signer,
    {
        let Signing { header, claims } = self.into_target();

        Ok(CompactSigning::new(header, Self::payload(claims)?).sign(key)?)
    }

    /// As [`sign`](Self::sign), with the public key of `key` in the header as its `jwk` (RFC 7515
    /// §4.1.3), as [`CompactSigning::sign_embedding_jwk`] writes it.
    pub fn sign_embedding_jwk<S>(self, key: &S) -> Result<CompactJws, JwtSigningErrors>
    where
        S: Signer + Publishes,
    {
        let Signing { header, claims } = self.into_target();

        Ok(CompactSigning::new(header, Self::payload(claims)?).sign_embedding_jwk(key)?)
    }

    /// The claims set as it is signed: refused if never valid, before the clock is read, and its
    /// `iat` the one it has or the clock of the system.
    fn payload(mut claims: Claims<Unsigned>) -> Result<Vec<u8>, JwtSigningErrors> {
        if let (Some(nbf), Some(exp)) = (claims.nbf(), claims.exp())
            && nbf >= exp
        {
            return Err(JwtSigningErrors::NeverValid);
        }

        Self::issued_at_or_now(&mut claims)?;

        Ok(claims.into_json().into_bytes())
    }

    /// Its `iat`: the one it has, or the clock of the system read now and kept as it, so the clock
    /// is read once for a token.
    fn issued_at_or_now(claims: &mut Claims<Unsigned>) -> Result<NumericDate, JwtSigningErrors> {
        let iat = match claims.iat() {
            Some(iat) => iat,

            None => NumericDate::now().map_err(JwtSigningErrors::Clock)?,
        };

        claims.issued_at(iat);

        Ok(iat)
    }
}

impl Sealed for Signing {
    fn header_mut(&mut self) -> &mut ProtectedHeader {
        &mut self.header
    }
}

impl HeaderTarget for Signing {}
