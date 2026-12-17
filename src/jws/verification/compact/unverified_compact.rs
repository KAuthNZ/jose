use std::ops::Deref;

use crate::base64url;

use crate::jws::Header;

use crate::jws::Payload;

use crate::jws::Verifier;

use crate::jws::TokenType;

use crate::jws::Extensions;

use crate::jws::Unverified;

use crate::jws::ContentType;

use crate::jws::VerifiedJws;

use crate::jws::HeaderBuilder;

use crate::jws::CompactErrors;

use crate::jws::VerificationErrors;

use crate::jws::HeaderRequirementErrors;

use crate::jws::verification::mode::ModeErrors;

use crate::jws::verification::compact_segments::CompactSegments;

/// A compact JWS with its payload inside (RFC 7515 §7.1), read and checked in shape, NOT
/// verified.
#[derive(Debug)]
pub struct UnverifiedCompact<'t> {
    header: Header<Unverified>,

    payload: Payload<Unverified>,

    /// Empty when the token has none: refused by every key, by its length.
    signature: Vec<u8>,

    /// `header.payload` as it came: what is verified (RFC 7515 §5.2), never encoded again.
    signing_input: &'t str,
}

impl<'t> UnverifiedCompact<'t> {
    pub(crate) fn read(token: &'t str) -> Result<Self, CompactErrors> {
        let CompactSegments {
            header,
            payload,
            signature,
            signing_input,
        } = CompactSegments::cut(token)?;

        let header = Header::read(header)?;

        if payload.is_empty() {
            return Err(ModeErrors::DetachedPayload.into());
        }

        if !header.b64() {
            return Err(ModeErrors::UnencodedPayload.into());
        }

        Ok(Self {
            header,
            payload: Payload::read(payload).map_err(|_| CompactErrors::PayloadNotBase64Url)?,
            signature: base64url::decode(signature)
                .map_err(|_| CompactErrors::SignatureNotBase64Url)?,
            signing_input,
        })
    }

    /// NOT authenticated: read it to choose the key and whether to verify.
    pub fn payload(&self) -> &Payload<Unverified> {
        &self.payload
    }

    /// For a JWT, which holds this token and looks at its header through its own `headers`.
    pub(crate) fn header(&self) -> &Header<Unverified> {
        &self.header
    }

    /// For a JWT, whose `extensions` step records here what it understood.
    pub(crate) fn header_mut(&mut self) -> &mut Header<Unverified> {
        &mut self.header
    }

    /// Its header: to look at it, NOT authenticated, and to require of it `typ`, `cty` and the
    /// extensions it may list, before the key.
    ///
    /// The setters of signing do not exist here, so nothing looks required that is never checked:
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jws::Jws;
    ///
    /// let _ = Jws::verifier("")
    ///     .compact()
    ///     .map(|compact| compact.headers().param("policy", "p"));
    /// ```
    pub fn headers(self) -> HeaderBuilder<Self> {
        HeaderBuilder::new(self)
    }

    /// The rules first, none needs the key: every extension in `crit` understood (RFC 7515
    /// §4.1.11), here only `b64`, and the `alg` of the token the one of the key
    /// (RFC 8725 §3.1). Then the signature, over the signing input as it came (RFC 7515 §5.2). To
    /// require `typ` or `cty`, or to understand an extension of yours, go through
    /// [`headers`](Self::headers).
    pub fn verify<V>(self, key: &V) -> Result<VerifiedJws, VerificationErrors>
    where
        V: Verifier,
    {
        self.header.check_crit()?;

        self.header.check_alg(key)?;

        key.verify(self.signing_input.as_bytes(), &self.signature)?;

        Ok(VerifiedJws::new(
            self.header.into_verified(),
            self.payload.into_verified(),
        ))
    }

    #[cfg(test)]
    pub(super) fn signing_input(&self) -> &'t str {
        self.signing_input
    }

    #[cfg(test)]
    pub(super) fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// The header of a compact JWS read, and what you require of it, each checked in its own step,
/// before the key. Its getters are the ones of [`Header`], through `Deref`.
impl<'t> HeaderBuilder<UnverifiedCompact<'t>> {
    /// The token must carry the `typ` of `T`, with or without `application/`, whatever the case
    /// (RFC 7515 §4.1.9): checked here, and a token without one is refused (RFC 8725 §3.11).
    ///
    /// `T::TYP` must be a media type, as when signing, or the crate that calls this does not
    /// build:
    ///
    /// ```compile_fail,E0080
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jws::TokenType;
    ///
    /// struct Bad;
    ///
    /// impl TokenType for Bad {
    ///     const TYP: &'static str = "at jwt";
    /// }
    ///
    /// let _ = Jws::verifier("")
    ///     .compact()
    ///     .map(|compact| compact.headers().typ::<Bad>());
    /// ```
    pub fn typ<T>(self) -> Result<Self, HeaderRequirementErrors>
    where
        T: TokenType,
    {
        self.target().header.check_typ::<T>()?;

        Ok(self)
    }

    /// As `typ`, for the `cty` of `C` (RFC 7515 §4.1.10).
    pub fn cty<C>(self) -> Result<Self, HeaderRequirementErrors>
    where
        C: ContentType,
    {
        self.target().header.check_cty::<C>()?;

        Ok(self)
    }

    /// The extensions of yours `crit` may list (RFC 7515 §4.1.11), checked here: each one the
    /// token lists must be one `E` names, and `E` may name more, since to understand one is not to
    /// require it. `b64` needs no asking. Without this step, `verify` refuses any other extension.
    ///
    /// The names of `E` follow the rules of a name marked critical when signing, or the crate that
    /// calls this does not build:
    ///
    /// ```compile_fail,E0080
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jws::Extensions;
    ///
    /// struct Bad;
    ///
    /// impl Extensions for Bad {
    ///     const NAMES: &'static [&'static str] = &["alg"];
    /// }
    ///
    /// let _ = Jws::verifier("")
    ///     .compact()
    ///     .map(|compact| compact.headers().extensions::<Bad>());
    /// ```
    ///
    /// Nor does it exist when signing, where a name in `crit` comes with its parameter:
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jws::Extensions;
    ///
    /// struct Policies;
    ///
    /// impl Extensions for Policies {
    ///     const NAMES: &'static [&'static str] = &["policy"];
    /// }
    ///
    /// let _ = Jws::signer().compact().headers().extensions::<Policies>();
    /// ```
    pub fn extensions<E>(mut self) -> Result<Self, HeaderRequirementErrors>
    where
        E: Extensions,
    {
        self.target_mut().header.understand::<E>()?;

        Ok(self)
    }

    /// As [`UnverifiedCompact::verify`], once what was required here has passed.
    ///
    /// ```
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// use kauthnz_jose::jws::Header;
    ///
    /// use kauthnz_jose::jws::TokenType;
    ///
    /// use kauthnz_jose::jws::Unverified;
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
    ///     .kid("2026-12")
    ///     .typ::<AccessToken>()
    ///     .payload("{}")
    ///     .sign(&key)?;
    ///
    /// // Whatever chooses the key gets the header as it came, before any signature.
    /// fn kid_of(header: &Header<Unverified>) -> Option<&str> {
    ///     header.kid()
    /// }
    ///
    /// let headers = Jws::verifier(&token).compact()?.headers();
    ///
    /// assert_eq!(kid_of(&headers), Some("2026-12"));
    ///
    /// let jws = headers.typ::<AccessToken>()?.verify(&key)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verify<V>(self, key: &V) -> Result<VerifiedJws, VerificationErrors>
    where
        V: Verifier,
    {
        self.into_target().verify(key)
    }
}

/// The header as it came, NOT authenticated: `&headers` is a `&Header<Unverified>`, to hand to
/// whatever chooses the key. `typ` and `cty` called on it are the requirements above, never the
/// getters.
impl<'t> Deref for HeaderBuilder<UnverifiedCompact<'t>> {
    type Target = Header<Unverified>;

    fn deref(&self) -> &Header<Unverified> {
        &self.target().header
    }
}
