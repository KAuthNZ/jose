use std::marker::PhantomData;

use serde_json::Map;

use base64ct::Base64;

use serde_json::Value;

use base64ct::Encoding;

use crate::jwk::Kid;

use crate::jwk::Jwk;

use crate::base64url;

use crate::header::B64;

use crate::key::Public;

use crate::jws::Verified;

use crate::jws::Verifier;

use crate::jws::Unverified;

use crate::json::JsonErrors;

use crate::header::AlgErrors;

use crate::header::B64Errors;

use crate::header::CtyErrors;

use crate::header::TypErrors;

use crate::header::TokenType;

use crate::header::CritErrors;

use crate::header::Extensions;

use crate::header::ContentType;

use crate::header::HeaderErrors;

use crate::jwa::SigningAlgorithm;

use crate::header::is_media_type;

use crate::header::MAX_HEADER_LEN;

use crate::jws::VerificationErrors;

use crate::json::parse_object_deep;

use crate::header::HeaderDecodingErrors;

use crate::header::JWS_REGISTERED_PARAMS;

use crate::header::assert_extension_names;

use super::header_read_errors::HeaderReadErrors;

use super::header_requirement_errors::HeaderRequirementErrors;

/// The protected header of a JWS (RFC 7515 §4), and `S` what is known of it: [`Unverified`] as it
/// came, read and checked in shape, NOT authenticated, to choose the key and whether to verify,
/// never to act on it; [`Verified`] once the signature over it is proven.
///
/// `jku`, `x5u` and `x5c` are only read: nothing is fetched. `jwk` is read as a public JWK.
/// `verify` takes no key from the header: only the one you pass.
#[derive(Debug, Clone, PartialEq)]
pub struct Header<S> {
    alg: SigningAlgorithm,

    b64: bool,

    crit: Vec<String>,

    /// The extensions `crit` lists, `b64` aside, still to be understood: each one leaves when
    /// `understand` finds it. One left when verifying refuses the token (RFC 7515 §4.1.11).
    extensions: Vec<String>,

    typ: Option<String>,

    cty: Option<String>,

    kid: Option<Kid>,

    jku: Option<String>,

    x5u: Option<String>,

    x5c: Option<Vec<String>>,

    x5t: Option<String>,

    x5t_s256: Option<String>,

    jwk: Option<Jwk<Public>>,

    extra: Map<String, Value>,

    state: PhantomData<S>,
}

impl Header<Unverified> {
    /// The encoded header as it came in the token. Its length is checked on the encoded form,
    /// before anything is decoded.
    pub(crate) fn read(encoded: &str) -> Result<Self, HeaderReadErrors> {
        if encoded.len() > base64url::encoded_len(MAX_HEADER_LEN) {
            return Err(HeaderErrors::TooLarge.into());
        }

        let json = base64url::decode(encoded).map_err(|_| HeaderDecodingErrors::NotBase64Url)?;

        let mut members =
            parse_object_deep(&json, MAX_HEADER_LEN).map_err(|error| match error {
                JsonErrors::Malformed => HeaderDecodingErrors::NotJson.into(),

                JsonErrors::TooLarge => HeaderReadErrors::from(HeaderErrors::TooLarge),

                JsonErrors::NotAnObject => HeaderDecodingErrors::NotAnObject.into(),

                JsonErrors::DuplicateMembers => HeaderDecodingErrors::DuplicateParams.into(),
            })?;

        let alg = Self::take_alg(&mut members)?;

        let crit = Self::take_crit(&mut members)?;

        // Before `b64` is taken out: it is one of the names `crit` may list.
        if crit.iter().any(|name| !members.contains_key(name)) {
            return Err(CritErrors::MissingParam.into());
        }

        let b64 = Self::take_b64(&mut members, &crit)?;

        let extensions = crit.iter().filter(|name| *name != B64).cloned().collect();

        let kid = Self::take_string(&mut members, "kid")?
            .map(Kid::read)
            .transpose()?;

        Ok(Self {
            alg,
            b64,
            kid,
            crit,
            extensions,
            cty: Self::take_string(&mut members, "cty").map_err(|_| CtyErrors::Invalid)?,
            jku: Self::take_string(&mut members, "jku")?,
            jwk: Self::take_jwk(&mut members)?,
            x5u: Self::take_string(&mut members, "x5u")?,
            typ: Self::take_string(&mut members, "typ").map_err(|_| TypErrors::Invalid)?,
            x5c: Self::take_x5c(&mut members)?,
            x5t: Self::take_thumbprint(&mut members, "x5t", 20)?,
            x5t_s256: Self::take_thumbprint(&mut members, "x5t#S256", 32)?,
            extra: members,
            state: PhantomData,
        })
    }

    /// Each extension `E` names leaves; one left means the JWS is invalid (RFC 7515 §4.1.11). A
    /// name of `E` the token doesn't list is fine: to understand one is not to require it.
    pub(crate) fn understand<E>(&mut self) -> Result<(), HeaderRequirementErrors>
    where
        E: Extensions,
    {
        const { assert_extension_names(E::NAMES) };

        self.extensions
            .retain(|extension| !E::NAMES.contains(&extension.as_str()));

        if !self.extensions.is_empty() {
            return Err(HeaderRequirementErrors::CritNotUnderstood);
        }

        Ok(())
    }

    /// Before the signature: an extension nobody understood is still here.
    pub(crate) fn check_crit(&self) -> Result<(), VerificationErrors> {
        if !self.extensions.is_empty() {
            return Err(VerificationErrors::CritNotUnderstood);
        }

        Ok(())
    }

    /// Before the signature: the `alg` of the key (RFC 8725 §3.1), never the one the token picks.
    pub(crate) fn check_alg<V>(&self, key: &V) -> Result<(), VerificationErrors>
    where
        V: Verifier,
    {
        if self.alg != key.alg() {
            return Err(VerificationErrors::AlgMismatch);
        }

        Ok(())
    }

    /// The `typ` of `T`, with or without `application/`, whatever the case (RFC 7515 §4.1.9). A
    /// token without one is refused (RFC 8725 §3.11).
    pub(crate) fn check_typ<T>(&self) -> Result<(), HeaderRequirementErrors>
    where
        T: TokenType,
    {
        const { assert!(is_media_type(T::TYP), "TokenType::TYP is not a media type") };

        let typ = self
            .typ
            .as_deref()
            .ok_or(HeaderRequirementErrors::TypMissing)?;

        if !T::matches(typ) {
            return Err(HeaderRequirementErrors::TypMismatch);
        }

        Ok(())
    }

    /// As [`check_typ`](Self::check_typ), for the `cty` of `C` (RFC 7515 §4.1.10).
    pub(crate) fn check_cty<C>(&self) -> Result<(), HeaderRequirementErrors>
    where
        C: ContentType,
    {
        const {
            assert!(
                is_media_type(C::CTY),
                "ContentType::CTY is not a media type"
            )
        };

        let cty = self
            .cty
            .as_deref()
            .ok_or(HeaderRequirementErrors::CtyMissing)?;

        if !C::matches(cty) {
            return Err(HeaderRequirementErrors::CtyMismatch);
        }

        Ok(())
    }

    /// Only once the signature over it is proven.
    pub(crate) fn into_verified(self) -> Header<Verified> {
        Header {
            alg: self.alg,
            b64: self.b64,
            crit: self.crit,
            extensions: self.extensions,
            typ: self.typ,
            cty: self.cty,
            kid: self.kid,
            jku: self.jku,
            x5u: self.x5u,
            x5c: self.x5c,
            x5t: self.x5t,
            x5t_s256: self.x5t_s256,
            jwk: self.jwk,
            extra: self.extra,
            state: PhantomData,
        }
    }

    fn take_alg(members: &mut Map<String, Value>) -> Result<SigningAlgorithm, AlgErrors> {
        match members.remove("alg") {
            None => Err(AlgErrors::Missing),

            Some(Value::String(name)) => {
                SigningAlgorithm::from_name(&name).ok_or(AlgErrors::Unsupported)
            }

            Some(_) => Err(AlgErrors::Invalid),
        }
    }

    /// A non-empty array of distinct names, none registered by RFC 7515 §4.1 (§4.1.11). Whether
    /// each is understood is decided after reading.
    fn take_crit(members: &mut Map<String, Value>) -> Result<Vec<String>, CritErrors> {
        let Some(value) = members.remove("crit") else {
            return Ok(Vec::new());
        };

        let Value::Array(items) = value else {
            return Err(CritErrors::Invalid);
        };

        if items.is_empty() {
            return Err(CritErrors::Empty);
        }

        let mut names: Vec<String> = Vec::with_capacity(items.len());

        for item in items {
            let Value::String(name) = item else {
                return Err(CritErrors::Invalid);
            };

            if JWS_REGISTERED_PARAMS.contains(&name.as_str()) {
                return Err(CritErrors::RegisteredParam);
            }

            if names.contains(&name) {
                return Err(CritErrors::Duplicate);
            }

            names.push(name);
        }

        Ok(names)
    }

    /// `false` changes the signing input, so `crit` has to list it (RFC 7797 §6). `true` may come
    /// without it: it is what no `b64` means.
    fn take_b64(members: &mut Map<String, Value>, crit: &[String]) -> Result<bool, B64Errors> {
        match members.remove(B64) {
            None | Some(Value::Bool(true)) => Ok(true),

            Some(Value::Bool(false)) if crit.iter().any(|name| name == B64) => Ok(false),

            Some(Value::Bool(false)) => Err(B64Errors::WithoutCrit),

            Some(_) => Err(B64Errors::Invalid),
        }
    }

    fn take_string(
        members: &mut Map<String, Value>,
        name: &'static str,
    ) -> Result<Option<String>, HeaderErrors> {
        match members.remove(name) {
            None => Ok(None),

            Some(Value::String(value)) => Ok(Some(value)),

            Some(_) => Err(HeaderErrors::InvalidParam(name)),
        }
    }

    /// The public key RFC 7515 §4.1.3 says it is, under the rules of any public JWK: a private one
    /// (RFC 9449 §4.2), `oct` or a malformed one refuses the token, whatever the token is for.
    fn take_jwk(members: &mut Map<String, Value>) -> Result<Option<Jwk<Public>>, HeaderReadErrors> {
        match members.remove("jwk") {
            None => Ok(None),

            Some(Value::Object(object)) => Ok(Some(Jwk::from_object(object)?)),

            Some(_) => Err(HeaderErrors::InvalidParam("jwk").into()),
        }
    }

    /// Canonical base64url of exactly `len` bytes: the length of the hash it names.
    fn take_thumbprint(
        members: &mut Map<String, Value>,
        name: &'static str,
        len: usize,
    ) -> Result<Option<String>, HeaderErrors> {
        let thumbprint = Self::take_string(members, name)?;

        if let Some(value) = &thumbprint
            && base64url::decode(value).map(|bytes| bytes.len()) != Ok(len)
        {
            return Err(HeaderErrors::InvalidParam(name));
        }

        Ok(thumbprint)
    }

    /// A non-empty array of standard base64 strings, none empty (RFC 7515 §4.1.6).
    fn take_x5c(members: &mut Map<String, Value>) -> Result<Option<Vec<String>>, HeaderErrors> {
        const INVALID: HeaderErrors = HeaderErrors::InvalidParam("x5c");

        let Some(value) = members.remove("x5c") else {
            return Ok(None);
        };

        let Value::Array(items) = value else {
            return Err(INVALID);
        };

        if items.is_empty() {
            return Err(INVALID);
        }

        let mut chain = Vec::with_capacity(items.len());

        for item in items {
            let Value::String(der) = item else {
                return Err(INVALID);
            };

            if Base64::decode_vec(&der).map_or(true, |der| der.is_empty()) {
                return Err(INVALID);
            }

            chain.push(der);
        }

        Ok(Some(chain))
    }
}

impl<S> Header<S> {
    /// What the token says it was signed with. The one verifying is the one of your key, never
    /// this (RFC 8725 §3.1): once [`Verified`], it is that one. `EdDSA` is read as `Ed25519`.
    pub fn alg(&self) -> SigningAlgorithm {
        self.alg
    }

    /// `false` only for `b64: false` listed in `crit` (RFC 7797).
    pub fn b64(&self) -> bool {
        self.b64
    }

    /// As it came: `b64` and the extensions. Empty when the header has no `crit`.
    pub fn crit(&self) -> &[String] {
        &self.crit
    }

    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }

    pub fn cty(&self) -> Option<&str> {
        self.cty.as_deref()
    }

    /// Under the rules of the `kid` of a JWK: one that breaks them could match no key.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_ref().map(Kid::as_str)
    }

    pub fn jku(&self) -> Option<&str> {
        self.jku.as_deref()
    }

    pub fn x5u(&self) -> Option<&str> {
        self.x5u.as_deref()
    }

    /// Standard base64 DER certificates, as they came (RFC 7515 §4.1.6). Never validated as a
    /// chain, not even once [`Verified`].
    pub fn x5c(&self) -> Option<&[String]> {
        self.x5c.as_deref()
    }

    pub fn x5t(&self) -> Option<&str> {
        self.x5t.as_deref()
    }

    pub fn x5t_s256(&self) -> Option<&str> {
        self.x5t_s256.as_deref()
    }

    /// The public key the token says it was signed with (RFC 7515 §4.1.3), read as any public JWK.
    /// `verify` never takes it on its own: once [`Verified`], the key that did was the one you
    /// passed. Pass this one only where the protocol says the token brings its own key, as a DPoP
    /// proof (RFC 9449 §4.3) or an ACME request (RFC 8555 §6.2): its signature then proves that the
    /// sender holds this key, not whose it is, which is checked apart, as `cnf.jkt` (RFC 9449 §6).
    pub fn jwk(&self) -> Option<&Jwk<Public>> {
        self.jwk.as_ref()
    }

    /// Every member RFC 7515 §4.1 doesn't register, nor `b64`.
    pub fn extra(&self) -> &Map<String, Value> {
        &self.extra
    }
}
