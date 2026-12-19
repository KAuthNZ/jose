# Changelog

The changes of each version. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-19

### Added

- `JwkSet<Public>::admits(Algorithm) -> bool`: whether some key of the set may be used with an
  algorithm, as its `kty`, curve, `alg`, `use` and `key_ops` allow. Which key it is stays unsaid:
  a key is still taken out by its `kid`.

### Security

- `curve25519-dalek` 5.1.0 as the minimum, through a direct dependency. `ed25519-dalek` 3.0.0
  allows 5.0.0, which has RUSTSEC-2026-0620 in its AVX-512 backend. That backend is used only in a
  build for AVX-512: `-C target-cpu=native` on such a CPU, `+avx512ifma,+avx512vl`, or the backend
  `cfg`. For Ed25519, the advisory gives as the worst case a valid signature, under a public key the
  attacker chose, that verifies as invalid.
- `crypto-bigint` 0.7.12 as the minimum. Its changelog lists under Security a branch and a
  leading-zero count of `BoxedMontyParams::new` made constant time.

## [0.1.0] - 2026-12-17

First release.

### Added

- JWS Compact Serialization (RFC 7515): attached and detached payloads, and unencoded payloads
  (RFC 7797), detached only.
- JWK and JWK Sets (RFC 7517): read, generate, export and publish. JWK Thumbprints (RFC 7638).
- JWT (RFC 7519) over a compact JWS: issue and verify. `iss`, `sub` and `aud` are compared with the
  values the verifier is given, and `exp` and `nbf`, when present, are checked with a leeway.
- Signature algorithms: HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256,
  ES384, ES512 and Ed25519 (RFC 8037, RFC 9864).
- The algorithm belongs to the key: a key is bound to one algorithm at compile time or at run
  time, and the `alg` of a header never selects it.
- Two backends: `rust_crypto`, the default, and `aws-lc-rs`.
- Feature `ml-dsa`, experimental: AKP keys and ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9964).
- Feature `x509`: the `x5c` of public JWKs, for self-signed certificates as in RFC 8705 §2.2.

[0.1.1]: https://github.com/KAuthNZ/jose/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/KAuthNZ/jose/tree/v0.1.0
