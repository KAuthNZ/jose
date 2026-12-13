# `x5c` vectors

Each certificate is the DER of an `x5c` entry, in the base64 RFC 7517 §4.7 writes it with.

- `rfc7517_appendix_b.json`: the JWK of RFC 7517 Appendix B, as published.
- `rfc9881_ml_dsa.json`: the self-signed certificates of RFC 9881 C.3, each with the public key
  of C.2 as an AKP JWK (RFC 9964): `pub` is the raw key the certificate carries (RFC 9881 §4).
- `rfc8410_x25519.json`: the certificate of RFC 8410 §10.2, of an X25519 key.
- `self_signed.json`: no RFC publishes a certificate of these keys, so each one was self-signed
  with OpenSSL 3.2.1 by a private key already in `testdata/`, written as DER:

  | Entry | Private key |
  |---|---|
  | P-256, and P-256 with the point compressed | `ec/rfc_keys.json`, RFC 7515 A.3.1 |
  | P-384 | `ec/rfc_keys.json`, RFC 7520 5.4.1 |
  | P-521 | `ec/rfc_keys.json`, RFC 7520 3.2, its `x` with a leading zero byte |
  | Ed25519 | `okp/rfc8032_ed25519_keys.json`, RFC 8032 7.1 TEST 1 |
  | RSASSA-PSS | `rsa/rfc_private_keys.json`, RFC 7515 A.2, in PKCS #8 as `id-RSASSA-PSS` |

  ```
  openssl ec -in p256.pem -conv_form compressed -out p256_compressed.pem
  openssl req -x509 -new -key KEY.pem -subj "/CN=kauthnz-jose x5c test" -days 3650 -out KEY.crt
  openssl verify -CAfile KEY.crt KEY.crt
  ```

  Each one verifies with its own key, and the key it carries was compared byte by byte with the
  one of its JWK, outside this crate. ECDSA signatures and serial numbers are random: running
  these again gives other certificates of the same keys.
