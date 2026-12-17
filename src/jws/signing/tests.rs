use rsa::Pss;

use sha2::Sha256;

use sha2::Sha384;

use sha2::Sha512;

use crate::key::Key;

use crate::base64url;

use rsa::Pkcs1v15Sign;

use sha2::Digest as _;

use serde_json::Value;

use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use crate::jwa::Ps256;

use crate::jwa::Ps384;

use crate::jwa::Ps512;

use crate::jwa::Rs256;

use crate::jwa::Rs384;

use crate::jwa::Rs512;

use crate::key::Secret;

use crate::jwa::Ed25519;

use crate::key::Private;

use super::signer::Signer;

use crate::jws::Verifier;

use elliptic_curve::SecretKey;

use rsa::traits::SignatureScheme;

use crate::key::material::PublicSide;

use crate::key::material::RsaPrivateKey;

use crate::key::material::Ed25519PrivateKey;

use crate::key::material::EcCurvePrivateKey;

use crate::key::material::RsaPrivateComponents;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 6979 writes a number without its leading zeros; RFC 7518 §3.4 writes it on `bytes`.
fn padded(hex: &str, bytes: usize) -> Vec<u8> {
    unhex(&format!("{hex:0>width$}", width = bytes * 2))
}

/// Each `(message, r, s)`, `R‖S` `width` bytes each, verified by `public`, and what `key` signs:
/// with RustCrypto, whose `k` is the one of RFC 6979, that very `R‖S`; with aws-lc, whose `k` is
/// drawn at random, a signature that verifies and is another each time.
fn signs_as_rfc_6979<S, V>(key: &S, public: &V, width: usize, vectors: [(&str, &str, &str); 2])
where
    S: Signer,
    V: Verifier,
{
    for (message, r, s) in vectors {
        let expected = [padded(r, width), padded(s, width)].concat();

        assert_eq!(
            public.verify(message.as_bytes(), &expected),
            Ok(()),
            "{message}"
        );

        #[cfg(feature = "rust_crypto")]
        assert_eq!(key.sign(message.as_bytes()), Ok(expected), "{message}");

        #[cfg(feature = "aws-lc-rs")]
        {
            let signed = key.sign(message.as_bytes()).unwrap();

            assert_eq!(
                public.verify(message.as_bytes(), &signed),
                Ok(()),
                "{message}"
            );

            assert_ne!(key.sign(message.as_bytes()), Ok(signed), "{message}");
        }
    }
}

pub(super) fn ed25519(seed: &[u8]) -> Key<Private<Ed25519>> {
    let seed: [u8; 32] = seed.try_into().unwrap();

    Key::from_held(Ed25519PrivateKey::from_seed(&seed).unwrap())
}

#[test]
fn ed25519_signs_as_rfc_8032_section_7_1_says() {
    // TEST 1, 2 and 3: secret key, message, signature.
    for (seed, message, signature) in [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ] {
        assert_eq!(
            ed25519(&unhex(seed)).sign(&unhex(message)),
            Ok(unhex(signature)),
            "{seed}"
        );
    }
}

/// The header of A.4 says `EdDSA` and this crate writes `Ed25519`: what is compared is the
/// signature of the same signing input, not the token.
#[test]
fn ed25519_signs_the_jws_of_rfc_8037_appendix_a_4() {
    let seed = base64url::decode("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A").unwrap();

    let signature = base64url::decode(
        "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
    )
    .unwrap();

    assert_eq!(
        ed25519(&seed).sign(b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"),
        Ok(signature)
    );
}

/// RFC 6979 A.2.5, with SHA-256: the hash JWA pairs with P-256.
#[test]
fn es256_signs_as_rfc_6979_appendix_a_2_5_says() {
    let key: Key<Private<Es256>> = Key::from_held(
        EcCurvePrivateKey::from_secret(
            SecretKey::from_slice(&padded(
                "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
                32,
            ))
            .unwrap(),
        )
        .unwrap(),
    );

    signs_as_rfc_6979(
        &key,
        &key.public(),
        32,
        [
            (
                "sample",
                "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
                "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
            ),
            (
                "test",
                "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
                "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
            ),
        ],
    );
}

/// RFC 6979 A.2.6, with SHA-384: the hash JWA pairs with P-384.
#[test]
fn es384_signs_as_rfc_6979_appendix_a_2_6_says() {
    let key: Key<Private<Es384>> = Key::from_held(EcCurvePrivateKey::from_secret(
        SecretKey::from_slice(&padded(
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5",
            48,
        ))
        .unwrap(),
    )
    .unwrap());

    signs_as_rfc_6979(
        &key,
        &key.public(),
        48,
        [
            (
                "sample",
                "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
                "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
            ),
            (
                "test",
                "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB",
                "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5",
            ),
        ],
    );
}

/// RFC 6979 A.2.7, with SHA-512: the hash JWA pairs with P-521. Its numbers have 521 bits, so
/// each half of `R‖S` starts with a zero byte that must stay.
#[test]
fn es512_signs_as_rfc_6979_appendix_a_2_7_says() {
    let key: Key<Private<Es512>> = Key::from_held(EcCurvePrivateKey::from_secret(
        SecretKey::from_slice(&padded(
            "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538",
            66,
        ))
        .unwrap(),
    )
    .unwrap());

    signs_as_rfc_6979(
        &key,
        &key.public(),
        66,
        [
            (
                "sample",
                "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA",
                "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A",
            ),
            (
                "test",
                "13E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10CDB93482FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D",
                "1FBD0013C674AA79CB39849527916CE301C66EA7CE8B80682786AD60F98F7E78A19CA69EFF5C57400E3B3A0AD66CE0978214D13BAF4E9AC60752F7B155E2DE4DCE3",
            ),
        ],
    );
}

/// The key of RFC 7515 A.1, the one its HS256 example signs with.
pub(super) fn rfc_7515_a_1() -> Key<Secret<Hs256>> {
    let secret = base64url::decode(
        "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
    )
    .unwrap();

    Key::from_bytes(&secret).unwrap()
}

#[test]
fn hs256_signs_the_jws_of_rfc_7515_appendix_a_1() {
    let signature = base64url::decode("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").unwrap();

    assert_eq!(
        rfc_7515_a_1().sign(b"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"),
        Ok(signature)
    );
}

/// RFC 4231 test cases 6 and 7: the only ones whose key, 131 bytes, is as long as RFC 7518 §3.2
/// asks of HS512, so that the key takes it.
fn signs_as_rfc_4231<S>(key: &S, case_6: &str, case_7: &str)
where
    S: Signer,
{
    let data_6 = "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374";

    let data_7 = "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b657920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c676f726974686d2e";

    assert_eq!(key.sign(&unhex(data_6)), Ok(unhex(case_6)), "test case 6");
    assert_eq!(key.sign(&unhex(data_7)), Ok(unhex(case_7)), "test case 7");
}

#[test]
fn hs256_hs384_and_hs512_sign_as_rfc_4231_says() {
    let secret = [0xaa; 131];

    signs_as_rfc_4231(
        &Key::<Secret<Hs256>>::from_bytes(&secret).unwrap(),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    );

    signs_as_rfc_4231(
        &Key::<Secret<Hs384>>::from_bytes(&secret).unwrap(),
        "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
        "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e",
    );

    signs_as_rfc_4231(
        &Key::<Secret<Hs512>>::from_bytes(&secret).unwrap(),
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
    );
}

/// RFC 7515 A.2, RFC 7516 A.1.3 and A.2.3, RFC 7520 3.4, 5.1.1, 5.2.1 and 6.1.
const RSA_RFC_KEYS: &str = include_str!("../../../testdata/rsa/rfc_private_keys.json");

/// The key of RFC 7515 A.2, the one its RS256 example signs with: 2048 bits, the least RFC 7518
/// §3.3 and §3.5 accept.
pub(super) fn rfc_7515_a_2() -> RsaPrivateKey {
    let Value::Array(keys) = serde_json::from_str(RSA_RFC_KEYS).unwrap() else {
        panic!("not an array");
    };

    let key = keys
        .iter()
        .find(|key| key.get("source").and_then(Value::as_str) == Some("RFC 7515 A.2"))
        .unwrap();

    let member = |name: &str| base64url::decode(key.get(name).and_then(Value::as_str).unwrap());

    let [n, e, d, p, q, dp, dq, qi] =
        ["n", "e", "d", "p", "q", "dp", "dq", "qi"].map(|name| member(name).unwrap());

    RsaPrivateKey::from_components(RsaPrivateComponents {
        n: &n,
        e: &e,
        d: &d,
        p: &p,
        q: &q,
        dp: &dp,
        dq: &dq,
        qi: &qi,
    })
    .unwrap()
}

/// Whether the public key of RFC 7515 A.2 takes `signature` over `hashed`, padded by `padding`.
fn rfc_7515_a_2_verifies<S>(padding: S, hashed: &[u8], signature: &[u8]) -> bool
where
    S: SignatureScheme,
{
    rfc_7515_a_2()
        .public()
        .public_key()
        .verify(padding, hashed, signature)
        .is_ok()
}

#[test]
fn rs256_signs_the_jws_of_rfc_7515_appendix_a_2() {
    let signature = base64url::decode(
        "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw",
    )
    .unwrap();

    let key: Key<Private<Rs256>> = Key::from_held(rfc_7515_a_2());

    assert_eq!(
        key.sign(b"eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"),
        Ok(signature)
    );
}

/// No RFC prints an RS384 or RS512 signature. The DigestInfo the backend checks carries the OID
/// of the hash (RFC 8017 §9.2), so a signature it takes for the hash the alg names (RFC 7518
/// §3.3) was made with that hash and no other.
#[test]
fn rs384_and_rs512_sign_with_the_hash_their_alg_names() {
    let input = b"eyJhbGciOiJSUzM4NCJ9.eyJpc3MiOiJqb2UifQ";

    let rs384 = Key::<Private<Rs384>>::from_held(rfc_7515_a_2())
        .sign(input)
        .unwrap();

    let rs512 = Key::<Private<Rs512>>::from_held(rfc_7515_a_2())
        .sign(input)
        .unwrap();

    assert!(rfc_7515_a_2_verifies(
        Pkcs1v15Sign::new::<Sha384>(),
        &Sha384::digest(input),
        &rs384
    ));

    assert!(rfc_7515_a_2_verifies(
        Pkcs1v15Sign::new::<Sha512>(),
        &Sha512::digest(input),
        &rs512
    ));
}

/// Two signatures of `input` by `key`, each taken by `verifies`, and different: PSS draws a new
/// salt each time (RFC 8017 §9.1.1), so none can be matched against a printed one.
fn signs_as_pss<S, V>(key: &S, input: &[u8], verifies: V)
where
    S: Signer,
    V: Fn(&[u8]) -> bool,
{
    let first = key.sign(input).unwrap();

    let second = key.sign(input).unwrap();

    assert_ne!(first, second);

    assert!(verifies(&first));

    assert!(verifies(&second));
}

/// `Pss::new` verifies with MGF1 over the same hash and a salt exactly as long as its output,
/// what RFC 7518 §3.5 asks of PS256, PS384 and PS512.
#[test]
fn ps256_ps384_and_ps512_sign_with_their_hash_and_a_new_salt_as_long() {
    let input = b"eyJhbGciOiJQUzI1NiJ9.eyJpc3MiOiJqb2UifQ";

    signs_as_pss(
        &Key::<Private<Ps256>>::from_held(rfc_7515_a_2()),
        input,
        |signature| rfc_7515_a_2_verifies(Pss::<Sha256>::new(), &Sha256::digest(input), signature),
    );

    signs_as_pss(
        &Key::<Private<Ps384>>::from_held(rfc_7515_a_2()),
        input,
        |signature| rfc_7515_a_2_verifies(Pss::<Sha384>::new(), &Sha384::digest(input), signature),
    );

    signs_as_pss(
        &Key::<Private<Ps512>>::from_held(rfc_7515_a_2()),
        input,
        |signature| rfc_7515_a_2_verifies(Pss::<Sha512>::new(), &Sha512::digest(input), signature),
    );
}
