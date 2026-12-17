use crate::key::Key;

use crate::base64url;

use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use crate::jwa::Ps256;

use crate::jwa::Ps384;

use crate::jwa::Rs256;

use serde_json::Value;

use crate::jwa::Ed25519;

use crate::key::Public;

use crate::key::Secret;

use elliptic_curve::FieldBytes;

use super::verifier::Verifier;

use crate::key::material::NamedCurve;

use crate::key::material::RsaPublicKey;

use super::verifier_errors::VerifierErrors;

use crate::key::material::EcCurvePublicKey;

use crate::key::material::Ed25519PublicKey;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 6979 writes a number without its leading zeros; RFC 7518 §3.4 writes it on `bytes`.
fn padded(hex: &str, bytes: usize) -> Vec<u8> {
    unhex(&format!("{hex:0>width$}", width = bytes * 2))
}

/// The point of `C` at `(x, y)`, each the full width of the field.
fn ec<C>(x: &[u8], y: &[u8]) -> EcCurvePublicKey<C>
where
    C: NamedCurve,
{
    EcCurvePublicKey::from_coordinates(
        &FieldBytes::<C>::try_from(x).unwrap(),
        &FieldBytes::<C>::try_from(y).unwrap(),
    )
    .unwrap()
}

/// Each `(message, r, s)` as `R‖S`, `width` bytes each, verified by `key`.
fn verifies_as_rfc_6979<V>(key: &V, width: usize, vectors: [(&str, &str, &str); 2])
where
    V: Verifier,
{
    for (message, r, s) in vectors {
        let signature = [padded(r, width), padded(s, width)].concat();

        assert_eq!(
            key.verify(message.as_bytes(), &signature),
            Ok(()),
            "{message}"
        );
    }
}

fn ed25519(public: &[u8]) -> Key<Public<Ed25519>> {
    let public: [u8; 32] = public.try_into().unwrap();

    Key::from_held(Ed25519PublicKey::from_bytes(&public).unwrap())
}

/// TEST 1, 2 and 3 of RFC 8032 §7.1: public key, message, signature.
const RFC_8032_TESTS: [(&str, &str, &str); 3] = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

#[test]
fn ed25519_verifies_as_rfc_8032_section_7_1_says() {
    for (public, message, signature) in RFC_8032_TESTS {
        assert_eq!(
            ed25519(&unhex(public)).verify(&unhex(message), &unhex(signature)),
            Ok(()),
            "{public}"
        );
    }
}

/// The header of A.5 says `EdDSA`; what is verified is the signature of its signing input.
#[test]
fn ed25519_verifies_the_jws_of_rfc_8037_appendix_a_5() {
    let public = base64url::decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").unwrap();

    let signature = base64url::decode(
        "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
    )
    .unwrap();

    assert_eq!(
        ed25519(&public).verify(
            b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc",
            &signature
        ),
        Ok(())
    );
}

/// RFC 6979 A.2.5: `sample` and `test` signed with SHA-256, the hash JWA pairs with P-256.
const RFC_6979_A_2_5: [(&str, &str, &str); 2] = [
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
];

/// RFC 6979 A.2.7: the same, with SHA-512, the hash JWA pairs with P-521.
const RFC_6979_A_2_7: [(&str, &str, &str); 2] = [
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
];

fn rfc_6979_a_2_5() -> Key<Public<Es256>> {
    Key::from_held(ec(
        &unhex("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"),
        &unhex("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"),
    ))
}

fn rfc_6979_a_2_7() -> Key<Public<Es512>> {
    Key::from_held(ec(
        &padded(
            "1894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD371123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4",
            66,
        ),
        &padded(
            "0493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A28A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5",
            66,
        ),
    ))
}

fn rfc_7515_a_3() -> Key<Public<Es256>> {
    Key::from_held(ec(
        &base64url::decode("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU").unwrap(),
        &base64url::decode("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0").unwrap(),
    ))
}

#[test]
fn es256_verifies_as_rfc_6979_appendix_a_2_5_says() {
    verifies_as_rfc_6979(&rfc_6979_a_2_5(), 32, RFC_6979_A_2_5);
}

/// RFC 6979 A.2.6, with SHA-384: the hash JWA pairs with P-384.
#[test]
fn es384_verifies_as_rfc_6979_appendix_a_2_6_says() {
    let key: Key<Public<Es384>> = Key::from_held(ec(
        &unhex(
            "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13",
        ),
        &unhex(
            "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720",
        ),
    ));

    verifies_as_rfc_6979(
        &key,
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

#[test]
fn es512_verifies_as_rfc_6979_appendix_a_2_7_says() {
    verifies_as_rfc_6979(&rfc_6979_a_2_7(), 66, RFC_6979_A_2_7);
}

/// Signed with a `k` of chance, not of RFC 6979: what most signers out there do.
#[test]
fn es256_and_es512_verify_the_jws_of_rfc_7515_appendices_a_3_and_a_4() {
    let es512: Key<Public<Es512>> = Key::from_held(ec(
        &base64url::decode(
            "AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk",
        )
        .unwrap(),
        &base64url::decode(
            "ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2",
        )
        .unwrap(),
    ));

    let a_3 = base64url::decode(
        "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
    )
    .unwrap();

    let a_4 = base64url::decode(
        "AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn",
    )
    .unwrap();

    assert_eq!(
        rfc_7515_a_3().verify(
            b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
            &a_3
        ),
        Ok(())
    );

    assert_eq!(
        es512.verify(b"eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA", &a_4),
        Ok(())
    );
}

/// What RFC 7518 §3.4 does not write: `R‖S` in DER, and P-521 with the zero that starts `R`
/// dropped, or the zeros that start both halves, as some libraries shorten them.
#[test]
fn ecdsa_refuses_der_and_a_shortened_signature() {
    let [(message, r, s), _] = RFC_6979_A_2_5;

    // Both start with a bit set, so each integer takes a zero before it.
    let der = [
        &[0x30, 0x46, 0x02, 0x21, 0x00][..],
        &unhex(r),
        &[0x02, 0x21, 0x00],
        &unhex(s),
    ]
    .concat();

    let [(message_521, r_521, s_521), _] = RFC_6979_A_2_7;

    let r_521 = padded(r_521, 66);

    let s_521 = padded(s_521, 66);

    assert_eq!((r_521[0], s_521[0]), (0, 0));

    let shortened = [&r_521[1..], &s_521].concat();

    let both_shortened = [&r_521[1..], &s_521[1..]].concat();

    let refused = Err(VerifierErrors::InvalidSignature);

    assert_eq!(rfc_6979_a_2_5().verify(message.as_bytes(), &der), refused);

    assert_eq!(
        rfc_6979_a_2_7().verify(message_521.as_bytes(), &shortened),
        refused
    );

    assert_eq!(
        rfc_6979_a_2_7().verify(message_521.as_bytes(), &both_shortened),
        refused
    );
}

/// The key of RFC 7515 A.1, the one its HS256 example signs with.
fn rfc_7515_a_1() -> Key<Secret<Hs256>> {
    let secret = base64url::decode(
        "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
    )
    .unwrap();

    Key::from_bytes(&secret).unwrap()
}

const RFC_7515_A_1_INPUT: &[u8] = b"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";

const RFC_7515_A_1_SIGNATURE: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

#[test]
fn hs256_verifies_the_jws_of_rfc_7515_appendix_a_1() {
    let signature = base64url::decode(RFC_7515_A_1_SIGNATURE).unwrap();

    assert_eq!(
        rfc_7515_a_1().verify(RFC_7515_A_1_INPUT, &signature),
        Ok(())
    );
}

/// RFC 4231 test cases 6 and 7: the only ones whose key, 131 bytes, is as long as RFC 7518 §3.2
/// asks of HS512, so that the key takes it.
fn verifies_as_rfc_4231<V>(key: &V, case_6: &str, case_7: &str)
where
    V: Verifier,
{
    let data_6 = "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374";

    let data_7 = "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b657920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c676f726974686d2e";

    assert_eq!(
        key.verify(&unhex(data_6), &unhex(case_6)),
        Ok(()),
        "test case 6"
    );

    assert_eq!(
        key.verify(&unhex(data_7), &unhex(case_7)),
        Ok(()),
        "test case 7"
    );
}

#[test]
fn hs256_hs384_and_hs512_verify_as_rfc_4231_says() {
    let secret = [0xaa; 131];

    verifies_as_rfc_4231(
        &Key::<Secret<Hs256>>::from_bytes(&secret).unwrap(),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    );

    verifies_as_rfc_4231(
        &Key::<Secret<Hs384>>::from_bytes(&secret).unwrap(),
        "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
        "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e",
    );

    verifies_as_rfc_4231(
        &Key::<Secret<Hs512>>::from_bytes(&secret).unwrap(),
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
    );
}

/// RFC 7518 §3.2: the tag is the whole HMAC, and nothing after it. The one of RFC 7515 A.1 with a
/// byte added: Wycheproof cuts tags short, but never makes one longer.
#[test]
fn hmac_refuses_a_tag_longer_than_its_hash() {
    let tag = base64url::decode(RFC_7515_A_1_SIGNATURE).unwrap();

    assert_eq!(
        rfc_7515_a_1().verify(RFC_7515_A_1_INPUT, &[tag.as_slice(), &[0]].concat()),
        Err(VerifierErrors::InvalidSignature)
    );
}

/// RFC 7515 A.2, RFC 7516 A.1.3 and A.2.3, RFC 7520 3.4, 5.1.1, 5.2.1 and 6.1.
const RSA_RFC_KEYS: &str = include_str!("../../../testdata/rsa/rfc_private_keys.json");

/// The public half, `n` and `e`, of the RSA key `source` prints.
fn rsa_rfc(source: &str) -> RsaPublicKey {
    let Value::Array(keys) = serde_json::from_str(RSA_RFC_KEYS).unwrap() else {
        panic!("not an array");
    };

    let key = keys
        .iter()
        .find(|key| key.get("source").and_then(Value::as_str) == Some(source))
        .unwrap();

    let member =
        |name: &str| base64url::decode(key.get(name).and_then(Value::as_str).unwrap()).unwrap();

    RsaPublicKey::from_components(&member("n"), &member("e")).unwrap()
}

/// `input` and its signature, base64url, verified by `key`.
fn verifies_as_printed<V>(key: &V, input: &str, signature: &str)
where
    V: Verifier,
{
    let signature = base64url::decode(signature).unwrap();

    assert_eq!(key.verify(input.as_bytes(), &signature), Ok(()), "{input}");
}

const RFC_7515_A_2_INPUT: &str = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";

const RFC_7515_A_2_SIGNATURE: &str = "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";

#[test]
fn rs256_verifies_the_jws_of_rfc_7515_appendix_a_2() {
    let key: Key<Public<Rs256>> = Key::from_held(rsa_rfc("RFC 7515 A.2"));

    verifies_as_printed(&key, RFC_7515_A_2_INPUT, RFC_7515_A_2_SIGNATURE);
}

/// The PS384 one is the only PSS signature an RFC prints: its salt as long as SHA-384, as RFC
/// 7518 §3.5 asks.
#[test]
fn rs256_and_ps384_verify_the_jws_of_rfc_7520_sections_4_1_and_4_2() {
    let payload = "SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4";

    verifies_as_printed(
        &Key::<Public<Rs256>>::from_held(rsa_rfc("RFC 7520 3.4")),
        &format!(
            "eyJhbGciOiJSUzI1NiIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9.{payload}"
        ),
        "MRjdkly7_-oTPTS3AXP41iQIGKa80A0ZmTuV5MEaHoxnW2e5CZ5NlKtainoFmKZopdHM1O2U4mwzJdQx996ivp83xuglII7PNDi84wnB-BDkoBwA78185hX-Es4JIwmDLJK3lfWRa-XtL0RnltuYv746iYTh_qHRD68BNt1uSNCrUCTJDt5aAE6x8wW1Kt9eRo4QPocSadnHXFxnt8Is9UzpERV0ePPQdLuW3IS_de3xyIrDaLGdjluPxUAhb6L2aXic1U12podGU0KLUQSE_oI-ZnmKJ3F4uOZDnd6QZWJushZ41Axf_fcIe8u9ipH84ogoree7vjbU5y18kDquDg",
    );

    verifies_as_printed(
        &Key::<Public<Ps384>>::from_held(rsa_rfc("RFC 7520 3.4")),
        &format!(
            "eyJhbGciOiJQUzM4NCIsImtpZCI6ImJpbGJvLmJhZ2dpbnNAaG9iYml0b24uZXhhbXBsZSJ9.{payload}"
        ),
        "cu22eBqkYDKgIlTpzDXGvaFfz6WGoz7fUDcfT0kkOy42miAh2qyBzk1xEsnk2IpN6-tPid6VrklHkqsGqDqHCdP6O8TTB5dDDItllVo6_1OLPpcbUrhiUSMxbbXUvdvWXzg-UD8biiReQFlfz28zGWVsdiNAUf8ZnyPEgVFn442ZdNqiVJRmBqrYRXe8P_ijQ7p8Vdz0TTrxUeT3lm8d9shnr2lfJT8ImUjvAA2Xez2Mlp8cBE5awDzT0qI0n6uiP1aCN_2_jLAeQTlqRHtfa64QQSUmFAAjVKPbByi7xho0uTOcbH510a6GYmJUAfmWjwZ6oD4ifKo8DYM-X72Eaw",
    );
}

/// `a + b`, both big endian and as long, the carry out of the top byte kept as one more.
fn plus(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut carry = 0;

    let mut sum: Vec<u8> = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .map(|(a, b)| {
            let digit = u16::from(*a) + u16::from(*b) + carry;

            carry = digit >> 8;

            digit.to_be_bytes()[1]
        })
        .collect();

    if carry > 0 {
        sum.push(1);
    }

    sum.reverse();

    sum
}

/// A signature exactly as long as `n` (RFC 8017 §8.2.2, step 1) and an integer below it (§5.2.2,
/// step 1). Signed by OpenSSL with the key of RFC 7515 A.2, found for its zero at the start: that
/// zero dropped, a zero added, and `n` added are each the same integer modulo `n`, so a lenient
/// verifier would take each as one more form of the same signature.
#[test]
fn rsa_refuses_a_signature_not_as_long_as_n_or_not_below_it() {
    let public = rsa_rfc("RFC 7515 A.2");

    let n = public.n();

    let key: Key<Public<Rs256>> = Key::from_held(public);

    let input = b"eyJhbGciOiJSUzI1NiJ9.eyJqdGkiOiI3NyJ9";

    let signature = base64url::decode(
        "ALOaPXiwBbmEo2JORYmMsLQqzommLtnefKolTMDdsi3McAob2f9KguTMTy2YhW5cGFmuDud5USVdSqxKM5RyKAg-DPKGB57CpwPxxHFdN010Igk4zN-4HLMlU9RvKxSl1D0w4LkHaXK6XFDQeKLX3rZMF3y3iqMmnWcqdVKvfpBfeEKVz8ogv-eewgythDD79unhrJ666DOwIgBqU-P9lYf9P21rsU2N-X_QK-GbSP_qQiz79qjg3MC5CqhBGMGwDshYUoGEAa2wk6M0XC6EFHMnF8R1btkilg7EqlcS6-11mc6dlyspoX8Y_69Q6IHsEwenGIBuJvgWv33qx-WhyA",
    )
    .unwrap();

    assert_eq!(key.verify(input, &signature), Ok(()));

    assert_eq!(signature[0], 0);

    let plus_n = plus(&signature, &n);

    assert_eq!(plus_n.len(), signature.len());

    let refused = Err(VerifierErrors::InvalidSignature);

    assert_eq!(key.verify(input, &signature[1..]), refused);

    assert_eq!(
        key.verify(input, &[&[0], signature.as_slice()].concat()),
        refused
    );

    assert_eq!(key.verify(input, &plus_n), refused);
}

/// RFC 7518 §3.5: the salt is as long as the hash. Signed by OpenSSL with the key of RFC 7515 A.2
/// and no salt, valid PSS otherwise: a verifier that looks for the salt would take it.
#[test]
fn ps256_refuses_a_salt_not_as_long_as_its_hash() {
    let key: Key<Public<Ps256>> = Key::from_held(rsa_rfc("RFC 7515 A.2"));

    let signature = base64url::decode(
        "nkiV_OxhNq38otV9gpuXZJmlIxjYSHAAcQLHLN6uq-uPBuxQUfmFl3jAfle8Dn_7YMTm4_06njlXKid--3Vu4sFMyYwYqMkv8QL1QxvK415IkTkoWxkAcxUvlkRi5I_Nn0b8rDWvskQXHLSFd8WUHQoRcRTuyK9bEZHUcqYFlX24_H1BvZmYpJaED1CSZFJ4rpYHRueDmUKj8H28OniGMjBLORDZwWS4Fat64fSNCvzTqg409yRgDdRrJN2cfSVrwSZh566YJkmJnMI8ulGUn26LqprIlBeudvTa9qquG6RQ_fBI25lgwqHC7Lnh1P4RrrSsZUYDJ_nDIFVOra09DQ",
    )
    .unwrap();

    assert_eq!(
        key.verify(b"eyJhbGciOiJQUzI1NiJ9.eyJpc3MiOiJqb2UifQ", &signature),
        Err(VerifierErrors::InvalidSignature)
    );
}
