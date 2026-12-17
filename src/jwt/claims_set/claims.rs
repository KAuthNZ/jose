use std::borrow::Cow;

use std::marker::PhantomData;

use std::collections::BTreeMap;

use serde_json::Map;

use serde_json::Value;

use serde::de::DeserializeOwned;

use crate::jwt::JwtId;

use crate::jwt::Issuer;

use crate::jwt::Leeway;

use crate::jwt::Subject;

use crate::json::Member;

use crate::jws::Verified;

use crate::jwt::Audience;

use crate::jws::Unverified;

use crate::json::JsonErrors;

use crate::jwt::NumericDate;

use crate::jws::MAX_TOKEN_LEN;

use crate::json::write_members;

use crate::jwt::ExtraClaimErrors;

use crate::json::parse_object_deep;

use crate::jwt::claims::validate_extra_claim;

use super::expected::Expected;

use super::unsigned::Unsigned;

use super::claims_read_errors::ClaimsReadErrors;

use super::claims_expectation_errors::ClaimsExpectationErrors;

/// The claims set of a JWT (RFC 7519 §4), and `S` what is known of it: [`Unverified`] as it came,
/// NOT authenticated, read to choose the key and whether to verify (`iss`), never to act on it;
/// [`Verified`](crate::jws::Verified) once the signature over it is proven; [`Expected`] what
/// you expect of it, set while verifying; [`Unsigned`] what you write, before the key signs it.
///
/// Each registered claim with its type, and one of the wrong type, `null` included, refused:
/// never taken for absent. Every other member as it came, except one that is `null`: a claim with
/// no value is no claim.
#[derive(Debug, Clone, PartialEq)]
pub struct Claims<S> {
    iss: Option<Issuer>,

    sub: Option<Subject>,

    aud: Option<Audience>,

    exp: Option<NumericDate>,

    nbf: Option<NumericDate>,

    iat: Option<NumericDate>,

    jti: Option<JwtId>,

    extra: Map<String, Value>,

    state: PhantomData<S>,
}

impl Claims<Unverified> {
    /// The payload of a compact JWS, never longer than its token. The registered claims are read
    /// in the order of RFC 7519 §4.1, so the first bad one is the one said.
    pub(crate) fn read(payload: &[u8]) -> Result<Self, ClaimsReadErrors> {
        let mut members =
            parse_object_deep(payload, MAX_TOKEN_LEN).map_err(|error| match error {
                JsonErrors::NotAnObject => ClaimsReadErrors::NotAnObject,

                JsonErrors::DuplicateMembers => ClaimsReadErrors::DuplicateClaims,

                JsonErrors::TooLarge | JsonErrors::Malformed => ClaimsReadErrors::NotJson,
            })?;

        let iss = members
            .remove("iss")
            .map(Issuer::read)
            .transpose()
            .map_err(ClaimsReadErrors::Iss)?;

        let sub = members
            .remove("sub")
            .map(Subject::read)
            .transpose()
            .map_err(ClaimsReadErrors::Sub)?;

        let aud = members
            .remove("aud")
            .map(Audience::read)
            .transpose()
            .map_err(ClaimsReadErrors::Aud)?;

        let exp = members
            .remove("exp")
            .map(NumericDate::read)
            .transpose()
            .map_err(ClaimsReadErrors::Exp)?;

        let nbf = members
            .remove("nbf")
            .map(NumericDate::read)
            .transpose()
            .map_err(ClaimsReadErrors::Nbf)?;

        let iat = members
            .remove("iat")
            .map(NumericDate::read)
            .transpose()
            .map_err(ClaimsReadErrors::Iat)?;

        let jti = members
            .remove("jti")
            .map(JwtId::read)
            .transpose()
            .map_err(ClaimsReadErrors::Jti)?;

        Ok(Self {
            iss,
            sub,
            aud,
            exp,
            nbf,
            iat,
            jti,
            extra: members
                .into_iter()
                .filter(|(_, value)| !value.is_null())
                .collect(),
            state: PhantomData,
        })
    }

    /// What you expect of them, claim by claim in the order of RFC 7519 §4.1, the first that is
    /// not what you expect said. An `iss` or an `aud` that came is never left unchecked: with none
    /// expected, it refuses the token. A `sub` only if you expect one.
    pub(crate) fn check(&self, expected: &Claims<Expected>) -> Result<(), ClaimsExpectationErrors> {
        self.check_iss(expected.iss.as_ref())?;

        self.check_sub(expected.sub.as_ref())?;

        self.check_aud(expected.aud.as_ref())
    }

    /// `exp` and `nbf` whenever they come (RFC 7519 §4.1.4, §4.1.5), with the leeway given, at the
    /// instant given or else by the clock of the system, read only when one of them came.
    pub(crate) fn check_dates(
        &self,
        at: Option<NumericDate>,
        leeway: Leeway,
    ) -> Result<(), ClaimsExpectationErrors> {
        self.check_exp(at, leeway)?;

        self.check_nbf(at, leeway)
    }

    /// The claims read as your own type `C`, by the name of each member: the extra ones carry no
    /// type of their own (RFC 7519 §4.2, §4.3), so `C` says it. Claims that do not fit, a member
    /// `C` needs missing or of another type, refuse the token; nothing is converted to fit.
    pub(crate) fn read_as<C>(self) -> Result<C, ClaimsExpectationErrors>
    where
        C: DeserializeOwned,
    {
        serde_json::from_value(self.into_value()).map_err(|_| ClaimsExpectationErrors::DoesNotFit)
    }

    /// Only once the signature over them is proven.
    pub(crate) fn into_verified(self) -> Claims<Verified> {
        Claims {
            iss: self.iss,
            sub: self.sub,
            aud: self.aud,
            exp: self.exp,
            nbf: self.nbf,
            iat: self.iat,
            jti: self.jti,
            extra: self.extra,
            state: PhantomData,
        }
    }

    fn check_iss(&self, expected: Option<&Issuer>) -> Result<(), ClaimsExpectationErrors> {
        match (self.iss.as_ref(), expected) {
            (None, None) => Ok(()),

            (Some(_), None) => Err(ClaimsExpectationErrors::IssNotExpected),

            (None, Some(_)) => Err(ClaimsExpectationErrors::IssMissing),

            (Some(iss), Some(expected)) if iss.as_str() == expected.as_str() => Ok(()),

            (Some(_), Some(_)) => Err(ClaimsExpectationErrors::IssMismatch),
        }
    }

    fn check_sub(&self, expected: Option<&Subject>) -> Result<(), ClaimsExpectationErrors> {
        match (self.sub.as_ref(), expected) {
            (_, None) => Ok(()),

            (None, Some(_)) => Err(ClaimsExpectationErrors::SubMissing),

            (Some(sub), Some(expected)) if sub.as_str() == expected.as_str() => Ok(()),

            (Some(_), Some(_)) => Err(ClaimsExpectationErrors::SubMismatch),
        }
    }

    /// Yours if one of its names is one of yours (RFC 7519 §4.1.3).
    fn check_aud(&self, ours: Option<&Audience>) -> Result<(), ClaimsExpectationErrors> {
        match (self.aud.as_ref(), ours) {
            (None, None) => Ok(()),

            (Some(_), None) => Err(ClaimsExpectationErrors::AudNotExpected),

            (None, Some(_)) => Err(ClaimsExpectationErrors::AudMissing),

            (Some(aud), Some(ours))
                if aud.values().iter().any(|name| ours.values().contains(name)) =>
            {
                Ok(())
            }

            (Some(_), Some(_)) => Err(ClaimsExpectationErrors::AudMismatch),
        }
    }

    /// Valid only before `exp` and the leeway after it (RFC 7519 §4.1.4).
    fn check_exp(
        &self,
        at: Option<NumericDate>,
        leeway: Leeway,
    ) -> Result<(), ClaimsExpectationErrors> {
        if let Some(exp) = self.exp
            && Self::instant(at)?.as_secs() >= exp.as_secs() + leeway.as_secs()
        {
            return Err(ClaimsExpectationErrors::Expired);
        }

        Ok(())
    }

    /// Valid from the leeway before `nbf` on (RFC 7519 §4.1.5).
    fn check_nbf(
        &self,
        at: Option<NumericDate>,
        leeway: Leeway,
    ) -> Result<(), ClaimsExpectationErrors> {
        if let Some(nbf) = self.nbf
            && Self::instant(at)?.as_secs() + leeway.as_secs() < nbf.as_secs()
        {
            return Err(ClaimsExpectationErrors::NotYetValid);
        }

        Ok(())
    }

    fn instant(at: Option<NumericDate>) -> Result<NumericDate, ClaimsExpectationErrors> {
        match at {
            Some(at) => Ok(at),

            None => NumericDate::now().map_err(ClaimsExpectationErrors::Clock),
        }
    }
}

/// Only what verifying compares is ever set: who issued it, for whom and about whom. `exp` and
/// `nbf` are judged at an instant, which is no claim; `iat`, `jti` and the extra claims say
/// something of one token alone, and nothing can be expected of them before it comes.
impl Claims<Expected> {
    pub(crate) fn new() -> Self {
        Self::empty()
    }

    pub(crate) fn issuer(&mut self, issuer: Issuer) {
        self.iss = Some(issuer);
    }

    pub(crate) fn subject(&mut self, subject: Subject) {
        self.sub = Some(subject);
    }

    pub(crate) fn audience(&mut self, audience: Audience) {
        self.aud = Some(audience);
    }
}

/// Each claim by its own setter: the registered ones valid by their type, the extra ones checked
/// as each is set, against those set before it.
impl Claims<Unsigned> {
    pub(crate) fn new() -> Self {
        Self::empty()
    }

    pub(crate) fn issuer(&mut self, issuer: Issuer) {
        self.iss = Some(issuer);
    }

    pub(crate) fn subject(&mut self, subject: Subject) {
        self.sub = Some(subject);
    }

    pub(crate) fn audience(&mut self, audience: Audience) {
        self.aud = Some(audience);
    }

    pub(crate) fn expiration_time(&mut self, exp: NumericDate) {
        self.exp = Some(exp);
    }

    pub(crate) fn not_before(&mut self, nbf: NumericDate) {
        self.nbf = Some(nbf);
    }

    pub(crate) fn issued_at(&mut self, iat: NumericDate) {
        self.iat = Some(iat);
    }

    pub(crate) fn jwt_id(&mut self, jti: JwtId) {
        self.jti = Some(jti);
    }

    pub(crate) fn add_extra(
        &mut self,
        name: Cow<'static, str>,
        value: Value,
    ) -> Result<(), ExtraClaimErrors> {
        validate_extra_claim(&name, &value, &self.extra)?;

        self.extra.insert(name.into_owned(), value);

        Ok(())
    }

    /// The claims set as it is signed, without whitespace, in the order of the names. No extra
    /// claim can take a registered name, so none is written twice.
    pub(crate) fn into_json(self) -> String {
        let aud = self.aud.as_ref().map(|aud| match aud {
            Audience::Single(value) => Member::Text(value),

            Audience::Many(values) => Member::List(values.iter().map(String::as_str).collect()),
        });

        let registered = [
            (
                "iss",
                self.iss.as_ref().map(|iss| Member::Text(iss.as_str())),
            ),
            (
                "sub",
                self.sub.as_ref().map(|sub| Member::Text(sub.as_str())),
            ),
            ("aud", aud),
            ("exp", self.exp.map(|exp| Member::Number(exp.as_secs()))),
            ("nbf", self.nbf.map(|nbf| Member::Number(nbf.as_secs()))),
            ("iat", self.iat.map(|iat| Member::Number(iat.as_secs()))),
            (
                "jti",
                self.jti.as_ref().map(|jti| Member::Text(jti.as_str())),
            ),
        ];

        let mut members: BTreeMap<&str, Member<'_>> = self
            .extra
            .iter()
            .map(|(name, value)| (name.as_str(), Member::Json(value)))
            .collect();

        members.extend(
            registered
                .into_iter()
                .filter_map(|(name, value)| value.map(|value| (name, value))),
        );

        write_members(&members)
    }
}

impl<S> Claims<S> {
    /// The claims set as a JSON object, `aud` in the form it was given or came. No extra claim can
    /// take a registered name, so none is written twice.
    fn into_value(self) -> Value {
        let registered = [
            ("iss", self.iss.map(|iss| Value::from(iss.as_str()))),
            ("sub", self.sub.map(|sub| Value::from(sub.as_str()))),
            (
                "aud",
                self.aud.map(|aud| match aud {
                    Audience::Single(value) => Value::from(value),

                    Audience::Many(values) => Value::from(values),
                }),
            ),
            ("exp", self.exp.map(|exp| Value::from(exp.as_secs()))),
            ("nbf", self.nbf.map(|nbf| Value::from(nbf.as_secs()))),
            ("iat", self.iat.map(|iat| Value::from(iat.as_secs()))),
            ("jti", self.jti.map(|jti| Value::from(jti.as_str()))),
        ];

        let mut members = self.extra;

        members.extend(
            registered
                .into_iter()
                .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value))),
        );

        Value::Object(members)
    }

    /// Nothing set: only for what is written, never for what came.
    fn empty() -> Self {
        Self {
            iss: None,
            sub: None,
            aud: None,
            exp: None,
            nbf: None,
            iat: None,
            jti: None,
            extra: Map::new(),
            state: PhantomData,
        }
    }

    pub fn iss(&self) -> Option<&Issuer> {
        self.iss.as_ref()
    }

    pub fn sub(&self) -> Option<&Subject> {
        self.sub.as_ref()
    }

    pub fn aud(&self) -> Option<&Audience> {
        self.aud.as_ref()
    }

    pub fn exp(&self) -> Option<NumericDate> {
        self.exp
    }

    pub fn nbf(&self) -> Option<NumericDate> {
        self.nbf
    }

    pub fn iat(&self) -> Option<NumericDate> {
        self.iat
    }

    pub fn jti(&self) -> Option<&JwtId> {
        self.jti.as_ref()
    }

    /// Every claim that is not one of RFC 7519 §4.1, as it came, without those that are `null`.
    pub fn extra(&self) -> &Map<String, Value> {
        &self.extra
    }
}
