use crate::header::typ::TokenType;

use crate::header::cty::ContentType;

use crate::header::targets::HeaderTarget;

use crate::header::media_type::is_media_type;

/// The protected header, held by `D`, which is what comes after it: when signing, the one being
/// made, every parameter but `alg`, which comes from the key; when verifying, the one received.
pub struct HeaderBuilder<D>(D);

/// Signing only: a target that verifies does not implement [`HeaderTarget`].
impl<D> HeaderBuilder<D>
where
    D: HeaderTarget,
{
    /// The `kid` of the header, by the rules of a JWK's own, checked when signing: the same ones
    /// the `kid` of a token is read by. A hint to find the key, never enough by itself to choose
    /// it (RFC 7515 §4.1.4).
    pub fn kid<K>(mut self, kid: K) -> HeaderBuilder<D>
    where
        K: Into<String>,
    {
        self.0.header_mut().kid = Some(kid.into());

        self
    }

    /// Must be `https` (RFC 7515 §4.1.2).
    pub fn jku<U>(mut self, url: U) -> HeaderBuilder<D>
    where
        U: Into<String>,
    {
        self.0.header_mut().jku = Some(url.into());

        self
    }

    /// Must be `https` (RFC 7515 §4.1.5).
    pub fn x5u<U>(mut self, url: U) -> HeaderBuilder<D>
    where
        U: Into<String>,
    {
        self.0.header_mut().x5u = Some(url.into());

        self
    }

    /// DER certificates, the one holding the signing key first (RFC 7515 §4.1.6).
    pub fn x5c(mut self, chain: Vec<Vec<u8>>) -> HeaderBuilder<D> {
        self.0.header_mut().x5c = Some(chain);

        self
    }

    /// SHA-1 of the DER certificate (RFC 7515 §4.1.7).
    pub fn x5t(mut self, thumbprint: &[u8; 20]) -> HeaderBuilder<D> {
        self.0.header_mut().x5t = Some(*thumbprint);

        self
    }

    /// SHA-256 of the DER certificate (RFC 7515 §4.1.8).
    pub fn x5t_s256(mut self, thumbprint: &[u8; 32]) -> HeaderBuilder<D> {
        self.0.header_mut().x5t_s256 = Some(*thumbprint);

        self
    }

    /// A header parameter of your own. A registered name, an empty one or a repeated one is
    /// refused when signing.
    pub fn param<V>(mut self, name: &'static str, value: V) -> HeaderBuilder<D>
    where
        V: Into<String>,
    {
        self.0.header_mut().extra.push((name, Into::into(value)));

        self
    }

    /// Like [`param`](Self::param), and also listed in `crit`: a recipient that does not
    /// understand it must reject the JWS (RFC 7515 §4.1.11). Its name follows the rules of an
    /// [`Extensions`](crate::header::Extensions), so a verifier can always name it.
    pub fn critical_param<V>(mut self, name: &'static str, value: V) -> HeaderBuilder<D>
    where
        V: Into<String>,
    {
        self.0.header_mut().crit.push(name);

        self.param(name, value)
    }

    /// The `typ` of the token (RFC 7515 §4.1.9), read from `T` so that the verifier requires the
    /// same literal.
    ///
    /// `T::TYP` must be a media type, or the crate that calls this does not build. `cargo
    /// check` does not catch it; `cargo build` and `cargo test` do.
    ///
    /// ```
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jws::TokenType;
    ///
    /// struct AccessToken;
    ///
    /// impl TokenType for AccessToken {
    ///     const TYP: &'static str = "at+jwt";
    /// }
    ///
    /// let _ = Jws::signer().compact().headers().typ::<AccessToken>();
    /// ```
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
    /// let _ = Jws::signer().compact().headers().typ::<Bad>();
    /// ```
    pub fn typ<T>(mut self) -> HeaderBuilder<D>
    where
        T: TokenType,
    {
        const { assert!(is_media_type(T::TYP), "TokenType::TYP is not a media type") };

        self.0.header_mut().typ = Some(T::TYP);

        self
    }

    /// As [`typ`](Self::typ), for `cty` (RFC 7515 §4.1.10), with the same check on `C::CTY`.
    ///
    /// ```compile_fail,E0080
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jws::ContentType;
    ///
    /// struct Bad;
    ///
    /// impl ContentType for Bad {
    ///     const CTY: &'static str = "";
    /// }
    ///
    /// let _ = Jws::signer().compact().headers().cty::<Bad>();
    /// ```
    pub fn cty<C>(mut self) -> HeaderBuilder<D>
    where
        C: ContentType,
    {
        const {
            assert!(
                is_media_type(C::CTY),
                "ContentType::CTY is not a media type"
            )
        };

        self.0.header_mut().cty = Some(C::CTY);

        self
    }
}

impl<D> HeaderBuilder<D> {
    pub(crate) fn new(target: D) -> Self {
        Self(target)
    }

    /// For a target that holds what was received: its getters read it.
    pub(crate) fn target(&self) -> &D {
        &self.0
    }

    /// For a step that checks what was received and records what it understood.
    pub(crate) fn target_mut(&mut self) -> &mut D {
        &mut self.0
    }

    pub(crate) fn into_target(self) -> D {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use crate::header::targets::Sealed as HeaderTargetSealed;

    use crate::header::protected_header::ProtectedHeader;

    use crate::header::typ::TokenType;

    use crate::header::cty::ContentType;

    use super::*;

    /// A target of the tests' own, so the builder is tested without either side.
    #[derive(Debug)]
    struct ForTests(ProtectedHeader);

    impl HeaderTargetSealed for ForTests {
        fn header_mut(&mut self) -> &mut ProtectedHeader {
            &mut self.0
        }
    }

    impl HeaderTarget for ForTests {}

    fn headers() -> HeaderBuilder<ForTests> {
        HeaderBuilder::new(ForTests(ProtectedHeader::default()))
    }

    struct AccessToken;

    impl TokenType for AccessToken {
        const TYP: &'static str = "at+jwt";
    }

    struct NestedJwt;

    impl ContentType for NestedJwt {
        const CTY: &'static str = "JWT";
    }

    #[test]
    fn typ_and_cty_come_from_the_marker_types() {
        let header = headers()
            .typ::<AccessToken>()
            .cty::<NestedJwt>()
            .into_target()
            .0;

        assert_eq!(header.typ, Some("at+jwt"));
        assert_eq!(header.cty, Some("JWT"));
    }

    #[test]
    fn every_setter_lands_in_its_field() {
        let header = headers()
            .kid("k1")
            .jku("https://example.com/jwks")
            .x5u("https://example.com/cert")
            .x5c(vec![vec![1, 2], vec![3]])
            .x5t(&[4; 20])
            .x5t_s256(&[5; 32])
            .into_target()
            .0;

        assert_eq!(header.kid.as_deref(), Some("k1"));
        assert_eq!(header.jku.as_deref(), Some("https://example.com/jwks"));
        assert_eq!(header.x5u.as_deref(), Some("https://example.com/cert"));
        assert_eq!(header.x5c, Some(vec![vec![1, 2], vec![3]]));
        assert_eq!(header.x5t, Some([4; 20]));
        assert_eq!(header.x5t_s256, Some([5; 32]));
    }

    #[test]
    fn a_repeated_param_is_kept_so_that_signing_can_refuse_it() {
        let header = headers()
            .param("tenant", "a")
            .param("tenant", "b")
            .into_target()
            .0;

        assert_eq!(
            header.extra,
            [("tenant", "a".to_owned()), ("tenant", "b".to_owned())]
        );
        assert!(header.crit.is_empty());
    }

    #[test]
    fn critical_param_is_also_listed_in_crit() {
        let header = headers()
            .param("tenant", "acme")
            .critical_param("policy", "strict")
            .into_target()
            .0;

        assert_eq!(
            header.extra,
            [
                ("tenant", "acme".to_owned()),
                ("policy", "strict".to_owned())
            ]
        );
        assert_eq!(header.crit, ["policy"]);
    }
}
