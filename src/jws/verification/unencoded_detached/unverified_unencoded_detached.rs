use std::ops::Deref;

use crate::base64url;

use crate::jws::Header;

use crate::jws::Verified;

use crate::jws::Verifier;

use crate::jws::TokenType;

use crate::jws::Extensions;

use crate::jws::Unverified;

use crate::jws::ContentType;

use crate::jws::HeaderBuilder;

use crate::jws::CompactErrors;

use crate::jws::VerificationErrors;

use crate::jws::HeaderRequirementErrors;

use crate::jws::verification::mode::ModeErrors;

use crate::jws::verification::compact_segments::CompactSegments;

/// A compact JWS whose payload is signed as it is and travels apart (RFC 7797), read and checked
/// in shape, NOT verified. `P` is the payload: none until it is given, and nothing verifies
/// before it.
///
/// ```compile_fail,E0599
/// use kauthnz_jose::key::Key;
///
/// use kauthnz_jose::jws::Jws;
///
/// use kauthnz_jose::jwa::Hs256;
///
/// use kauthnz_jose::key::Secret;
///
/// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32]).unwrap();
///
/// let _ = Jws::verifier("").unencoded_detached().unwrap().verify(&key);
/// ```
///
/// Nor is its header looked at before it: `headers()` is the last step before the key.
///
/// ```compile_fail,E0599
/// use kauthnz_jose::jws::Jws;
///
/// let _ = Jws::verifier("").unencoded_detached().map(|detached| detached.headers());
/// ```
#[derive(Debug)]
pub struct UnverifiedUnencodedDetached<'t, P = ()> {
    header: Header<Unverified>,

    payload: P,

    /// Empty when the token has none: refused by every key, by its length.
    signature: Vec<u8>,

    /// The header as it came: the signing input is it, a dot and the payload given, as it is
    /// (RFC 7797 §3).
    encoded_header: &'t str,
}

impl<'t> UnverifiedUnencodedDetached<'t> {
    pub(crate) fn read(token: &'t str) -> Result<Self, CompactErrors> {
        let CompactSegments {
            header: encoded_header,
            payload,
            signature,
            ..
        } = CompactSegments::cut(token)?;

        let header = Header::read(encoded_header)?;

        if !payload.is_empty() {
            return Err(ModeErrors::AttachedPayload.into());
        }

        if header.b64() {
            return Err(ModeErrors::EncodedPayload.into());
        }

        Ok(Self {
            header,
            payload: (),
            signature: base64url::decode(signature)
                .map_err(|_| CompactErrors::SignatureNotBase64Url)?,
            encoded_header,
        })
    }

    /// The payload that was signed, as it is: any byte, since it never goes in the token (RFC 7797
    /// §5.1).
    pub fn payload<'p>(self, payload: &'p [u8]) -> UnverifiedUnencodedDetached<'t, &'p [u8]> {
        UnverifiedUnencodedDetached {
            header: self.header,
            payload,
            signature: self.signature,
            encoded_header: self.encoded_header,
        }
    }
}

impl<'t, 'p> UnverifiedUnencodedDetached<'t, &'p [u8]> {
    /// Its header, with the payload given: to look at it, NOT authenticated, and to require of it
    /// `typ`, `cty` and the extensions it may list, before the key.
    pub fn headers(self) -> HeaderBuilder<Self> {
        HeaderBuilder::new(self)
    }

    /// The rules of the header first, as in [`UnverifiedCompact::verify`]. Then the signature,
    /// over the header as it came, a dot and the payload given, as it is. Only the header comes
    /// out: the payload is yours already.
    ///
    /// [`UnverifiedCompact::verify`]: crate::jws::UnverifiedCompact::verify
    pub fn verify<V>(self, key: &V) -> Result<Header<Verified>, VerificationErrors>
    where
        V: Verifier,
    {
        self.header.check_crit()?;

        self.header.check_alg(key)?;

        let mut signing_input = self.encoded_header.as_bytes().to_vec();

        signing_input.push(b'.');

        signing_input.extend_from_slice(self.payload);

        key.verify(&signing_input, &self.signature)?;

        Ok(self.header.into_verified())
    }
}

/// The header of a compact JWS whose payload is signed as it is and travels apart, with the
/// payload given, and what you require of it, each checked in its own step, before the key. Its
/// getters are the ones of [`Header`], through `Deref`.
impl<'t, 'p> HeaderBuilder<UnverifiedUnencodedDetached<'t, &'p [u8]>> {
    /// As in [`UnverifiedCompact`]: the token must carry the `typ` of `T`, checked here.
    ///
    /// [`UnverifiedCompact`]: crate::jws::UnverifiedCompact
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

    /// As in [`UnverifiedCompact`]: the extensions of yours `crit` may list, checked here.
    ///
    /// [`UnverifiedCompact`]: crate::jws::UnverifiedCompact
    pub fn extensions<E>(mut self) -> Result<Self, HeaderRequirementErrors>
    where
        E: Extensions,
    {
        self.target_mut().header.understand::<E>()?;

        Ok(self)
    }

    /// As [`UnverifiedUnencodedDetached::verify`], once what was required here has passed.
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
    /// // A `.` would break a compact JWS with its payload inside; apart, any byte goes.
    /// let payload = b"$.02";
    ///
    /// let token = Jws::signer()
    ///     .unencoded_detached()
    ///     .headers()
    ///     .typ::<AccessToken>()
    ///     .payload(payload)
    ///     .sign(&key)?;
    ///
    /// let header = Jws::verifier(&token)
    ///     .unencoded_detached()?
    ///     .payload(payload)
    ///     .headers()
    ///     .typ::<AccessToken>()?
    ///     .verify(&key)?;
    ///
    /// assert!(!header.b64());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verify<V>(self, key: &V) -> Result<Header<Verified>, VerificationErrors>
    where
        V: Verifier,
    {
        self.into_target().verify(key)
    }
}

/// The header as it came, NOT authenticated: `&headers` is a `&Header<Unverified>`, to hand to
/// whatever chooses the key. `typ` and `cty` called on it are the requirements above, never the
/// getters.
impl<'t, 'p> Deref for HeaderBuilder<UnverifiedUnencodedDetached<'t, &'p [u8]>> {
    type Target = Header<Unverified>;

    fn deref(&self) -> &Header<Unverified> {
        &self.target().header
    }
}
