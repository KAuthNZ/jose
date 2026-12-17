# Wycheproof test vectors

Copied as they are from [C2SP/wycheproof](https://github.com/C2SP/wycheproof), `testvectors_v1/`,
commit `a3d5d1423f2592d6646836a45a21a1b209da9f4d` (2026-10-23), under the Apache License 2.0
(`LICENSE`). Each file comes with the test that runs it, through the public API only.

| File | Run by |
|---|---|
| `ed25519_test.json` | `tests/jws/wycheproof/ed25519.rs`; its keys of small or mixed order, `acceptable` for Wycheproof, are refused when read |
| `ecdsa_secp256r1_sha256_p1363_test.json`, `ecdsa_secp384r1_sha384_p1363_test.json`, `ecdsa_secp521r1_sha512_p1363_test.json` | `tests/jws/wycheproof/ecdsa.rs`; `R‖S` is the signature of RFC 7518 §3.4 |
| `hmac_sha256_test.json`, `hmac_sha384_test.json`, `hmac_sha512_test.json` | `tests/jws/wycheproof/hmac.rs`; its keys shorter than their hash and its tags cut short, valid for Wycheproof, are refused (RFC 7518 §3.2) |
| `rsa_signature_{2048,4096}_sha{256,384,512}_test.json` | `tests/jws/wycheproof/rsa.rs`; its keys of `e = 3` are refused when read, and the signature without the `NULL` of its DigestInfo, `acceptable` for Wycheproof, is refused |
| `rsa_pss_2048_sha256_mgf1_32_test.json`, `rsa_pss_{2048,4096}_sha384_mgf1_48_test.json`, `rsa_pss_4096_sha512_mgf1_{64,32}_test.json` | `tests/jws/wycheproof/rsa.rs`; the salt of 32 bytes under SHA-512, valid for Wycheproof, is refused (RFC 7518 §3.5) |
| `mldsa_44_verify_test.json`, `mldsa_65_verify_test.json`, `mldsa_87_verify_test.json` | `tests/jws/wycheproof/ml_dsa.rs`, with the feature `ml-dsa`; its keys of another length are refused when read, and its signatures under a context, valid for Wycheproof, are refused (RFC 9964 §5) |
| `json_web_signature_test.json` | `tests/jws/wycheproof/json_web_signature.rs`; where it and this crate part is listed there, each with its reason |
| `json_web_key_test.json` | `tests/jwk/wycheproof/json_web_key.rs`; each refused key with its reason, the sets of secrets read by `JwkSet::read_secret`, and tcId 4, invalid for Wycheproof, opened: its second secret, not canonical base64url, is left out, and the key left signed the token |

To refresh them, download the same files from a newer commit and update the hash above.
