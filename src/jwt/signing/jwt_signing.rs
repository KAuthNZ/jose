use std::borrow::Cow;

use serde_json::Value;

use crate::jwt::Jwt;

use crate::jws::Signer;

use crate::jwk::Publishes;

use crate::jwt::JwtId;

use crate::jwt::Claims;

use crate::jwt::Issuer;

use crate::jwt::Subject;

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

    /// `exp` (RFC 7519 §4.1.4): valid only before it.
    pub fn expiration_time(mut self, exp: NumericDate) -> Self {
        self.target_mut().claims.expiration_time(exp);

        self
    }

    /// `nbf` (RFC 7519 §4.1.5): valid from it on.
    pub fn not_before(mut self, nbf: NumericDate) -> Self {
        self.target_mut().claims.not_before(nbf);

        self
    }

    /// `iat` (RFC 7519 §4.1.6). Without it, the clock of the system when it is signed.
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
    /// (RFC 7519 §7.1). Its `iat` is the one given, or else the clock of the system read here, once
    /// (RFC 7519 §4.1.6).
    ///
    /// ```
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
    /// // No `iat` was given: the clock of the system, when it was signed.
    /// assert!(jwt.claims().iat().is_some());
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

    /// The claims set as it is signed, its `iat` the one given or the clock of the system.
    fn payload(mut claims: Claims<Unsigned>) -> Result<Vec<u8>, JwtSigningErrors> {
        if claims.iat().is_none() {
            claims.issued_at(NumericDate::now().map_err(JwtSigningErrors::Clock)?);
        }

        Ok(claims.into_json().into_bytes())
    }
}

impl Sealed for Signing {
    fn header_mut(&mut self) -> &mut ProtectedHeader {
        &mut self.header
    }
}

impl HeaderTarget for Signing {}
