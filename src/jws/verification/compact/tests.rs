use crate::jws::Jws;

use crate::key::Key;

use crate::base64url;

use crate::jwa::Es256;

use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jws::Signer;

use crate::key::Secret;

use crate::key::Private;

use crate::jws::Verifier;

use crate::jws::TokenType;

use crate::jws::Extensions;

use crate::jws::ContentType;

use super::UnverifiedCompact;

use crate::jws::CompactErrors;

use crate::jws::HeaderBuilder;

use crate::jws::VerifierErrors;

use crate::jwa::SigningAlgorithm;

use crate::jws::VerificationErrors;

use crate::jws::HeaderRequirementErrors;

use crate::jws::constants::MAX_TOKEN_LEN;

use crate::jws::verification::mode::ModeErrors;

const RFC_7515_A_1_SIGNING_INPUT: &str = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";

const RFC_7515_A_1_SIGNATURE: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// The secret RFC 7515 A.1 signs its HS256 example with.
const RFC_7515_A_1_SECRET: &str =
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";

/// RFC 7797 §4.1, `{"alg":"HS256"}` signing `$.02`: the token the form cases are cut from.
const HEADER: &str = "eyJhbGciOiJIUzI1NiJ9";

const PAYLOAD: &str = "JC4wMg";

const SIGNATURE: &str = "5mvfOroL-g7HyqJoozehmsaqmvTYGEq5jTI1gVvoEoQ";

/// RFC 7797 §4.2: `{"alg":"HS256","b64":false,"crit":["b64"]}`.
const UNENCODED_HEADER: &str = "eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19";

fn error_of(token: &str) -> Option<CompactErrors> {
    UnverifiedCompact::read(token).err()
}

fn refusal_of<V>(token: &str, key: &V) -> Option<VerificationErrors>
where
    V: Verifier,
{
    Jws::verifier(token).compact().unwrap().verify(key).err()
}

fn rfc_7515_a_1_token() -> String {
    format!("{RFC_7515_A_1_SIGNING_INPUT}.{RFC_7515_A_1_SIGNATURE}")
}

fn rfc_7515_a_1_secret() -> Vec<u8> {
    base64url::decode(RFC_7515_A_1_SECRET).unwrap()
}

fn rfc_7515_a_1_key() -> Key<Secret<Hs256>> {
    Key::from_bytes(&rfc_7515_a_1_secret()).unwrap()
}

/// Signed by hand with the key of RFC 7515 A.1: the header as written, `$.02` inside.
fn signed(header: &str) -> String {
    let input = format!("{}.{PAYLOAD}", base64url::encode(header.as_bytes()));

    let signature = rfc_7515_a_1_key().sign(input.as_bytes()).unwrap();

    format!("{input}.{}", base64url::encode(&signature))
}

/// The `typ` of RFC 7515 A.1.
struct Jwt;

impl TokenType for Jwt {
    const TYP: &'static str = "JWT";
}

struct AccessToken;

impl TokenType for AccessToken {
    const TYP: &'static str = "at+jwt";
}

/// A nested JWT (RFC 7519 §5.2).
struct NestedJwt;

impl ContentType for NestedJwt {
    const CTY: &'static str = "JWT";
}

/// The extension of the example of RFC 7515 §4.1.11.
struct Exp;

impl Extensions for Exp {
    const NAMES: &'static [&'static str] = &["exp"];
}

struct Policy;

impl Extensions for Policy {
    const NAMES: &'static [&'static str] = &["policy"];
}

struct ExpAndPolicy;

impl Extensions for ExpAndPolicy {
    const NAMES: &'static [&'static str] = &["exp", "policy"];
}

fn headers_of(token: &str) -> HeaderBuilder<UnverifiedCompact<'_>> {
    Jws::verifier(token).compact().unwrap().headers()
}

fn typ_refusal<T>(token: &str) -> Option<HeaderRequirementErrors>
where
    T: TokenType,
{
    Jws::verifier(token)
        .compact()
        .unwrap()
        .headers()
        .typ::<T>()
        .err()
}

fn cty_refusal<C>(token: &str) -> Option<HeaderRequirementErrors>
where
    C: ContentType,
{
    Jws::verifier(token)
        .compact()
        .unwrap()
        .headers()
        .cty::<C>()
        .err()
}

/// RFC 7515 A.1: the header with its CRLF and space, so a signing input encoded again would not be
/// the one signed.
#[test]
fn reads_the_jws_of_rfc_7515_appendix_a_1() {
    let token = rfc_7515_a_1_token();

    let compact = UnverifiedCompact::read(&token).unwrap();

    assert_eq!(
        compact.payload().as_bytes(),
        b"{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}"
    );

    assert_eq!(compact.signing_input(), RFC_7515_A_1_SIGNING_INPUT);

    assert_eq!(
        compact.signature(),
        [
            116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212,
            37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121
        ]
    );

    assert_eq!(compact.headers().alg(), SigningAlgorithm::Hs256);
}

/// Exactly the limit is read; one byte more is refused, and before it is split.
#[test]
fn the_token_is_measured_before_it_is_split() {
    let token = |payload: usize| format!("{HEADER}.{}.{SIGNATURE}", "A".repeat(payload));

    let fits = MAX_TOKEN_LEN - token(0).len();

    assert_eq!(token(fits).len(), MAX_TOKEN_LEN);

    assert_eq!(error_of(&token(fits)), None);

    assert_eq!(
        error_of(&token(fits + 1)),
        Some(CompactErrors::TokenTooLarge)
    );

    assert_eq!(
        error_of(&".".repeat(MAX_TOKEN_LEN + 1)),
        Some(CompactErrors::TokenTooLarge)
    );
}

/// Two segments, four, a trailing dot, and the five of a JWE (RFC 7516 §7.1).
#[test]
fn what_is_not_three_segments_is_not_compact() {
    for token in [
        String::new(),
        HEADER.to_owned(),
        format!("{HEADER}.{PAYLOAD}"),
        format!("{HEADER}.{PAYLOAD}.{SIGNATURE}."),
        format!("{HEADER}.{PAYLOAD}.{PAYLOAD}.{SIGNATURE}"),
        format!("{HEADER}.{PAYLOAD}.{PAYLOAD}.{PAYLOAD}.{SIGNATURE}"),
    ] {
        assert_eq!(error_of(&token), Some(CompactErrors::NotCompact), "{token}");
    }
}

/// RFC 7515 Appendix F, and RFC 7797 §4.2: that its payload is detached is said before its `b64`.
#[test]
fn a_detached_payload_is_not_read_as_compact() {
    for token in [
        format!("{HEADER}..{SIGNATURE}"),
        format!("{UNENCODED_HEADER}..A5dxf2s96_n5FLueVuW1Z_vh161FwXZC4YLPff6dmDY"),
    ] {
        assert_eq!(
            error_of(&token),
            Some(CompactErrors::Mode(ModeErrors::DetachedPayload)),
            "{token}"
        );
    }
}

/// `Zm9v` is also base64url: read as `foo`, it would not be the payload that was signed.
#[test]
fn an_unencoded_payload_inside_is_refused() {
    for payload in ["$02", "Zm9v"] {
        assert_eq!(
            error_of(&format!("{UNENCODED_HEADER}.{payload}.{SIGNATURE}")),
            Some(CompactErrors::Mode(ModeErrors::UnencodedPayload)),
            "{payload}"
        );
    }
}

/// Unused bits set, a length no encoder gives, the standard alphabet, padding.
#[test]
fn the_payload_and_the_signature_are_only_canonical_base64url() {
    for segment in ["Zh", "Zm9vY", "Zm+v", "Zg=="] {
        assert_eq!(
            error_of(&format!("{HEADER}.{segment}.{SIGNATURE}")),
            Some(CompactErrors::PayloadNotBase64Url),
            "{segment}"
        );

        assert_eq!(
            error_of(&format!("{HEADER}.{PAYLOAD}.{segment}")),
            Some(CompactErrors::SignatureNotBase64Url),
            "{segment}"
        );
    }
}

/// RFC 7515 A.1 through the whole chain, with the key of its example.
#[test]
fn verifies_the_jws_of_rfc_7515_appendix_a_1() {
    let jws = Jws::verifier(&rfc_7515_a_1_token())
        .compact()
        .unwrap()
        .verify(&rfc_7515_a_1_key())
        .unwrap();

    assert_eq!(
        jws.payload().as_bytes(),
        b"{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}"
    );
}

/// A key of the same alg that did not sign it: refused by the signature, the one check left.
#[test]
fn another_key_of_the_same_alg_refuses_it() {
    let other = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32]).unwrap();

    assert_eq!(
        refusal_of(&rfc_7515_a_1_token(), &other),
        Some(VerificationErrors::Verifier(
            VerifierErrors::InvalidSignature
        ))
    );
}

/// RFC 8725 §2.1: the token says HS256, so a key typed with another alg refuses it for its alg,
/// not its signature: the very secret of A.1 as HS384, and a public key.
#[test]
fn the_alg_is_the_one_of_the_key_never_the_one_of_the_token() {
    let token = rfc_7515_a_1_token();

    let hs384 = Key::<Secret<Hs384>>::from_bytes(&rfc_7515_a_1_secret()).unwrap();

    assert_eq!(
        refusal_of(&token, &hs384),
        Some(VerificationErrors::AlgMismatch)
    );

    let es256 = Key::<Private<Es256>>::generate().unwrap().public();

    assert_eq!(
        refusal_of(&token, &es256),
        Some(VerificationErrors::AlgMismatch)
    );
}

/// RFC 8725 §3.11: a token is taken only as the type asked for, and one without `typ` as none.
#[test]
fn typ_is_the_one_asked_for() {
    let token = rfc_7515_a_1_token();

    assert_eq!(typ_refusal::<Jwt>(&token), None);

    assert_eq!(
        typ_refusal::<AccessToken>(&token),
        Some(HeaderRequirementErrors::TypMismatch)
    );

    assert_eq!(
        typ_refusal::<Jwt>(&signed(r#"{"alg":"HS256"}"#)),
        Some(HeaderRequirementErrors::TypMissing)
    );
}

/// `cty` from its own member, never from `typ`: A.1 has `"typ":"JWT"` and no `cty`.
#[test]
fn cty_is_the_one_asked_for() {
    assert_eq!(
        cty_refusal::<NestedJwt>(&signed(r#"{"alg":"HS256","cty":"JWT"}"#)),
        None
    );

    assert_eq!(
        cty_refusal::<NestedJwt>(&signed(r#"{"alg":"HS256","cty":"example"}"#)),
        Some(HeaderRequirementErrors::CtyMismatch)
    );

    assert_eq!(
        cty_refusal::<NestedJwt>(&rfc_7515_a_1_token()),
        Some(HeaderRequirementErrors::CtyMissing)
    );
}

/// RFC 7515 §4.1.11, with the `exp` of its example: every extension the token lists understood,
/// not one of them; understanding more than it lists is fine, since it requires nothing.
#[test]
fn crit_takes_the_extensions_you_understand() {
    let key = rfc_7515_a_1_key();

    let exp = signed(r#"{"alg":"HS256","crit":["exp"],"exp":1363284000}"#);

    let both = signed(r#"{"alg":"HS256","crit":["exp","policy"],"exp":1363284000,"policy":"p"}"#);

    let none = signed(r#"{"alg":"HS256"}"#);

    assert_eq!(
        headers_of(&exp)
            .extensions::<Exp>()
            .unwrap()
            .verify(&key)
            .err(),
        None
    );

    assert_eq!(
        headers_of(&exp).extensions::<Policy>().err(),
        Some(HeaderRequirementErrors::CritNotUnderstood)
    );

    assert_eq!(
        headers_of(&both).extensions::<Exp>().err(),
        Some(HeaderRequirementErrors::CritNotUnderstood)
    );

    assert_eq!(
        headers_of(&both)
            .extensions::<ExpAndPolicy>()
            .unwrap()
            .verify(&key)
            .err(),
        None
    );

    assert_eq!(
        headers_of(&none)
            .extensions::<ExpAndPolicy>()
            .unwrap()
            .verify(&key)
            .err(),
        None
    );
}

/// RFC 7515 §4.1.11: an extension nobody understood refuses a token whose signature is good, with
/// or without `headers`, and before the signature is looked at; `b64`, the one this crate
/// processes, needs no asking.
#[test]
fn an_extension_nobody_understood_refuses_the_token() {
    let key = rfc_7515_a_1_key();

    let other = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32]).unwrap();

    let exp = signed(r#"{"alg":"HS256","crit":["exp"],"exp":1363284000}"#);

    assert_eq!(
        refusal_of(&exp, &key),
        Some(VerificationErrors::CritNotUnderstood)
    );

    assert_eq!(
        headers_of(&exp).verify(&key).err(),
        Some(VerificationErrors::CritNotUnderstood)
    );

    assert_eq!(
        refusal_of(&exp, &other),
        Some(VerificationErrors::CritNotUnderstood)
    );

    assert_eq!(
        refusal_of(
            &signed(r#"{"alg":"HS256","b64":true,"crit":["b64"]}"#),
            &key
        ),
        None
    );
}
