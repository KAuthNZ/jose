# kauthnz-jose

[![crates.io](https://img.shields.io/crates/v/kauthnz-jose.svg)](https://crates.io/crates/kauthnz-jose)
[![docs.rs](https://img.shields.io/docsrs/kauthnz-jose)](https://docs.rs/kauthnz-jose)
[![License](https://img.shields.io/crates/l/kauthnz-jose.svg)](#license)
[![MSRV](https://img.shields.io/badge/MSRV-1.88-blue.svg)](#minimum-supported-rust-version)

**JWS, JWK and JWT for Rust, where the algorithm belongs to the key.**

Each key is bound to one signing algorithm. A `Key<Public<Es256>>` verifies ES256 tokens only;
the `alg` header of a token never selects the algorithm. The algorithm is set once, when the key
is created or read, as a type parameter or from configuration.

- **JWS** in the Compact Serialization, with the payload attached, detached or unencoded (RFC 7797).
- **JWK and JWK Sets**: read, generate, export, publish, select a key by `kid`.
- **JWT**: typed registered claims, custom claim types, explicit typing, all checks run before the
  signature.
- **Two backends**: RustCrypto or aws-lc. ML-DSA behind a feature flag.
- **No `unsafe`, no panics, no I/O.**

## Contents

- [Supported standards](#supported-standards)
- [Concepts](#concepts)
- [Keys](#keys)
- [JWK Sets](#jwk-sets)
- [JWS](#jws)
- [JWT](#jwt)
- [End-to-end examples](#end-to-end-examples)
- [ML-DSA (experimental)](#ml-dsa-experimental)
- [Supported algorithms](#supported-algorithms)
- [Backends](#backends)
- [Optional features](#optional-features)
- [Error types](#error-types)
- [Security](#security)
- [Test vectors](#test-vectors)
- [Development checks](#development-checks)
- [Minimum supported Rust version](#minimum-supported-rust-version)
- [Versioning](#versioning)
- [License](#license)

## Supported standards

| Specification | Status | Coverage |
|---|---|---|
| RFC 7515, JWS | Partial | Compact Serialization, attached and detached payloads (Appendix F). JSON Serialization planned for 0.2. |
| RFC 7516, JWE | Planned for 0.2 | A JWE passed where a JWT is expected is rejected (RFC 8725bis §2.3). |
| RFC 7517, JWK | Implemented | Keys and JWK Sets: read, generate, export, publish. `x5c` with the `x509` feature. |
| RFC 7518, JWA | Partial | Signature algorithms (§3). Key management and content encryption (§4, §5) planned for 0.2. |
| RFC 7519, JWT | Implemented | Compact JWS only. Nested JWTs are not processed. |
| RFC 7638 | Implemented | JWK Thumbprints. Default `kid` of generated keys. |
| RFC 7797 | Implemented | Unencoded payloads, detached only. |
| RFC 8037 | Partial | Ed25519. Ed448, X25519 and X448 are not supported. |
| RFC 8705 §2.2 | Implemented | Self-signed certificates in `x5c`, with the `x509` feature. |
| RFC 8725, draft-ietf-oauth-rfc8725bis | Followed | See [Security](#security). |
| RFC 9068 | Partial | The `typ` header, through `TokenType`. The profile rules are left to the application. |
| RFC 9864 | Implemented | `Ed25519` as a fully specified algorithm. `EdDSA` is read as `Ed25519`. |
| RFC 9964 | Experimental | AKP keys and ML-DSA, with the `ml-dsa` feature. |
| RFC 6979 | `rust_crypto` only | Deterministic ECDSA. See [Backends](#backends). |

## Concepts

### Key modes and algorithms

A key type has two parameters: the mode and the algorithm.

| Mode | Signs | Verifies | Example |
|---|:---:|:---:|---|
| `Private<A>` | ✓ | | `Key<Private<Es256>>` signs ES256 |
| `Public<A>` | | ✓ | `Key<Public<Es256>>` verifies ES256 |
| `Secret<A>` | ✓ | ✓ | `Key<Secret<Hs256>>` signs and verifies HS256 |

`Key<M>` is the key material alone. `Jwk<M>` wraps a key with its JWK members: `kid`, `key_ops`
and, with the `x509` feature, certificates. A `Jwk<M>` signs and verifies like its key, and writes
its `kid` in the header. A JWK that is read but not bound, `Jwk<Public>`, has no algorithm and can
neither sign nor verify.

### Algorithm binding

| Method | Algorithm source | Result |
|---|---|---|
| `bind::<Es256>()` | Type parameter | `Jwk<Public<Es256>>` |
| `bind_expected(SigningAlgorithm::Es256)` | Runtime value | `AnyBoundPublic` |

Both methods apply the same checks: the key type, the curve, and the declared `alg`, `use` and
`key_ops` must allow the algorithm. Otherwise the bind fails.

Do not pass the `alg` header of a token to `bind_expected` for a trusted key: the token would
select the algorithm (RFC 8725 §3.1). The only exception is a key sent inside the token itself,
checked against an allowlist. See
[Embed the public key in the header](#embed-the-public-key-in-the-header).

### Builder call order

Each builder method returns a type that exposes only the methods valid at that point:

```text
Jws::signer()      → compact() | compact_detached() | unencoded_detached()
                   → [headers() → kid, typ, cty, param, critical_param…]
                   → payload(…) → sign(&key)

Jws::verifier(&t)  → compact()? | compact_detached()? | unencoded_detached()?
                   → [payload(…), detached only] → headers()
                   → [typ, cty, extensions]? → verify(&key)

Jwt::signer()      → [headers() → kid, typ…] → claims()
                   → issuer, subject, audience, expires_in, jwt_id, extra… → sign(&key)

Jwt::verifier(&t)? → [claims() → issuer, subject, audience, leeway, at…] → headers()
                   → [typ, cty, extensions]? → verify(&key) | verify_as::<C>(&key)
```

`verify` is only available after `headers()`. On a detached JWS, `headers()` is only available
after `payload()`. Requirements are set through builder methods and stored in the builder; they are
not passed as arguments to `verify`.

### Guarantees

- **No `unsafe`.** `unsafe_code` is forbidden.
- **No panics.** `unwrap`, `expect`, `panic!` and indexing are denied in the library. Invalid input
  returns an error.
- **No I/O.** The crate reads only the bytes it is given. It does not fetch `jku`, `x5u` or
  `jwks_uri`, read files or environment variables, or require an async runtime.
- **No logging.** Private and secret keys do not implement `Debug`. Errors do not contain token
  text.
- **Zeroized secrets.** Private and secret members are zeroized on drop, from the parsed JSON to
  the key material.

## Keys

### Create a secret key

```rust
use kauthnz_jose::key::Key;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::jwa::Hs512;

use kauthnz_jose::key::Secret;

use kauthnz_jose::key::KeyErrors;

// Random bytes from the operating system, as long as the HS256 hash.
let generated = Key::<Secret<Hs256>>::generate()?;

// Existing bytes: at least as long as the hash (RFC 7518 §3.2).
let given = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32])?;

// HS512 requires 64 bytes.
let short = Key::<Secret<Hs512>>::from_bytes(&[0x2a; 32]);

assert_eq!(short.err(), Some(KeyErrors::SecretTooShort));
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Generate a key pair

```rust
use kauthnz_jose::key::Key;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwa::Es256;

use kauthnz_jose::jwa::Ps256;

use kauthnz_jose::key::Private;

use kauthnz_jose::key::RsaModulus;

// The default `kid` is the JWK Thumbprint (RFC 7638).
let signer = Jwk::<Private<Es256>>::generate()?;

assert_eq!(signer.kid(), Some(signer.thumbprint().to_string().as_str()));

// The public key, with the same algorithm and `kid`.
let verifier = signer.public();

// RSA: 2048, 3072 or 4096 bits.
let rsa = Jwk::<Private<Ps256>>::generate_rsa(RsaModulus::Bits2048)?;

// Key material without JWK members.
let key = Key::<Private<Es256>>::generate()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Read a JWK and bind it to an algorithm

```rust
use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwa::Es256;

use kauthnz_jose::jwa::Es384;

use kauthnz_jose::jwk::BindErrors;

use kauthnz_jose::jwa::SigningAlgorithm;

// RFC 7515 Appendix A.3: a P-256 key.
let json = r#"{"kty":"EC","crv":"P-256",
    "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
    "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;

// Algorithm as a type parameter: `Jwk<Public<Es256>>`.
let typed = Jwk::read_public(json.as_bytes())?.bind::<Es256>()?;

// Algorithm as a runtime value: `AnyBoundPublic`.
let bound = Jwk::read_public(json.as_bytes())?.bind_expected(SigningAlgorithm::Es256)?;

// A P-256 key cannot be bound to ES384.
let refused = Jwk::read_public(json.as_bytes())?.bind::<Es384>();

assert_eq!(refused.err(), Some(BindErrors::NotACandidate));
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Set a custom `kid`

```rust
use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::key::Private;

use kauthnz_jose::jwa::Ed25519;

use kauthnz_jose::jwk::KidErrors;

use kauthnz_jose::jwk::Thumbprint;

let signer = Jwk::<Private<Ed25519>>::generate()?.with_kid("2026-12-tenant-a")?;

assert_eq!(signer.kid(), Some("2026-12-tenant-a"));

// Reset the `kid` to the thumbprint.
let signer = signer.with_kid(Thumbprint::of)?;

// The same rules as a `kid` read from a JWK apply.
assert_eq!(signer.with_kid(" padded").err(), Some(KidErrors::SpaceAtEdge));
# Ok::<(), Box<dyn std::error::Error>>(())
```

The `kid` is stored in the key, so the published JWK Set and the token headers always match.

### Build a JWK from a key

```rust
use kauthnz_jose::key::Key;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwa::Es256;

use kauthnz_jose::jwk::KeyOp;

use kauthnz_jose::key::Private;

let key = Key::<Private<Es256>>::generate()?;

// `kty`, `crv`, `alg` and `use` come from the key type.
let jwk = Jwk::from_key(key)
    .set_kid("2026-12")
    .set_key_ops(&[KeyOp::Sign])
    .build()?;

// `key_ops` must match the key mode: a public key cannot sign.
let public = Key::<Private<Es256>>::generate()?.public();

assert!(Jwk::from_key(public).set_key_ops(&[KeyOp::Sign]).build().is_err());
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Export a JWK

```rust
use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwa::Es256;

use kauthnz_jose::key::Private;

let signer = Jwk::<Private<Es256>>::generate()?;

// Public members, `kid`, `alg` and `use`. No private member.
let public = signer.to_public_json();

// Public and private members, in a buffer zeroized on drop. Consumes the key.
let stored = signer.into_private_json()?;

// Read the stored key back.
let signer = Jwk::read_private(stored.as_bytes())?.bind::<Es256>()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

`to_public_json` is not available on secret keys, and `into_private_json` is not available on
public keys.

## JWK Sets

### Publish a JWK Set

```rust
use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwk::JwkSet;

use kauthnz_jose::key::Private;

use kauthnz_jose::jwa::SigningAlgorithm;

// Current and next key, both published for rotation.
let current = Jwk::<Private>::generate_expected(SigningAlgorithm::Es256)?;

let next = Jwk::<Private>::generate_expected(SigningAlgorithm::Es256)?;

// Public keys only, each with a distinct `kid`.
let jwks = JwkSet::publish(&[current.public(), next.public()])?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Select a key by `kid`

```rust
use kauthnz_jose::jwk::JwkSet;

use kauthnz_jose::jwa::Ed25519;

// A fetched JWK Set with one supported key and one unsupported key.
let fetched = r#"{"keys":[
    {"kty":"OKP","crv":"Ed25519","kid":"2026-12",
     "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
    {"kty":"future","kid":"2027-01"}
]}"#;

let set = JwkSet::read_public(fetched.as_bytes())?;

// Unsupported keys are skipped and reported (RFC 7517 §5).
assert_eq!(set.discarded().len(), 1);

// The `kid` selects the key. The algorithm comes from your code.
let jwk = set.get(Some("2026-12"))?.bind::<Ed25519>()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Check a set against declared algorithms

```rust
use kauthnz_jose::jwk::JwkSet;

use kauthnz_jose::jwa::Algorithm;

use kauthnz_jose::jwa::SigningAlgorithm;

// A client registers its keys and the algorithm it signs with.
let jwks = br#"{"keys":[
    {"kty":"OKP","crv":"Ed25519","kid":"2026-12",
     "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
]}"#;

let set = JwkSet::read_public(jwks)?;

// Some key takes it, after its `kty`, curve, `alg`, `use` and `key_ops`.
assert!(set.admits(Algorithm::Signing(SigningAlgorithm::Ed25519)));

assert!(!set.admits(Algorithm::Signing(SigningAlgorithm::Es256)));
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Read a set of secret keys

```rust
use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::jwk::JwkSet;

// From local configuration, not from a `jwks_uri`.
let config = br#"{"keys": [
    {"kty": "oct", "kid": "2026-12", "k": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"},
    {"kty": "oct", "kid": "2026-11", "k": "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio"}
]}"#;

let secrets = JwkSet::read_secret(config)?;

// `get` returns a copy, zeroized on drop.
let key = secrets.get(Some("2026-12"))?.bind::<Hs256>()?;

// `read_public` rejects any set that contains a secret.
assert!(JwkSet::read_public(config).is_err());
# Ok::<(), Box<dyn std::error::Error>>(())
```

## JWS

### Sign and verify a compact JWS

```rust
use kauthnz_jose::key::Key;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::key::Secret;

let key = Key::<Secret<Hs256>>::generate()?;

// `header.payload.signature` (RFC 7515 §7.1). The payload can be any bytes.
let token = Jws::signer().compact().payload("any bytes at all").sign(&key)?;

let jws = Jws::verifier(&token).compact()?.headers().verify(&key)?;

assert_eq!(jws.payload().as_bytes(), b"any bytes at all");
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Sign and verify a detached payload

The payload is sent separately, for example as a request body. The token has the form
`header..signature` (RFC 7515 Appendix F).

```rust
use kauthnz_jose::key::Key;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::key::Secret;

let key = Key::<Secret<Hs256>>::generate()?;

let body = r#"{"event":"invoice.paid","invoice":"in_42"}"#;

let signature = Jws::signer().compact_detached().payload(body).sign(&key)?;

// The receiver passes the payload it received.
let header = Jws::verifier(&signature)
    .compact_detached()?
    .payload(body.as_bytes())
    .headers()
    .verify(&key)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Sign and verify an unencoded payload

With `b64: false` (RFC 7797), the payload is signed as raw bytes instead of base64url. Any byte is
allowed, including `.`. The crate writes `b64` and adds it to `crit`.

```rust
use kauthnz_jose::key::Key;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::key::Secret;

let key = Key::<Secret<Hs256>>::generate()?;

let payload = b"$.02";

let signature = Jws::signer().unencoded_detached().payload(payload).sign(&key)?;

let header = Jws::verifier(&signature)
    .unencoded_detached()?
    .payload(payload)
    .headers()
    .verify(&key)?;

assert!(!header.b64());
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Set and require header parameters

`alg` is always taken from the key and cannot be set. Other parameters are set in `headers()` when
signing. Requirements on a received header are set in `headers()` before `verify`.

```rust
use kauthnz_jose::key::Key;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::key::Secret;

use kauthnz_jose::jws::TokenType;

use kauthnz_jose::jws::Extensions;

use kauthnz_jose::jws::VerificationErrors;

/// The `typ` of an access token (RFC 9068 §2.1).
struct AccessToken;

impl TokenType for AccessToken {
    const TYP: &'static str = "at+jwt";
}

/// A critical extension (RFC 7515 §4.1.11).
struct Policies;

impl Extensions for Policies {
    const NAMES: &'static [&'static str] = &["policy"];
}

let key = Key::<Secret<Hs256>>::generate()?;

let token = Jws::signer()
    .compact()
    .headers()
    .kid("2026-12")
    .typ::<AccessToken>()
    .param("tenant", "acme")
    .critical_param("policy", "strict")
    .payload("{}")
    .sign(&key)?;

// `crit` lists `policy`, and the verifier does not declare it.
let refused = Jws::verifier(&token).compact()?.headers().verify(&key);

assert_eq!(refused.err(), Some(VerificationErrors::CritNotUnderstood));

let jws = Jws::verifier(&token)
    .compact()?
    .headers()
    .typ::<AccessToken>()?
    .extensions::<Policies>()?
    .verify(&key)?;

assert_eq!(jws.header().extra()["policy"], "strict");
# Ok::<(), Box<dyn std::error::Error>>(())
```

Registered names (`alg`, `crit`, `b64`, `jwk`…) are rejected as custom parameters. The names in
`Extensions::NAMES` are checked at compile time with the rules of `crit`.

### Embed the public key in the header

A client that proves possession of a key sends its public key in the `jwk` header
(RFC 7515 §4.1.3). Because the key comes from the token, the algorithm also comes from the token.
Check it against an allowlist before binding.

```rust
use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwa::Es256;

use kauthnz_jose::key::Private;

use kauthnz_jose::jwa::SigningAlgorithm;

const ACCEPTED: [SigningAlgorithm; 2] = [SigningAlgorithm::Es256, SigningAlgorithm::Ed25519];

let client = Jwk::<Private<Es256>>::generate()?;

let proof = Jws::signer()
    .compact()
    .payload(r#"{"htm":"POST","htu":"https://rs.example/orders"}"#)
    .sign_embedding_jwk(&client)?;

let headers = Jws::verifier(&proof).compact()?.headers();

let alg = headers.alg();

if !ACCEPTED.contains(&alg) {
    return Err("algorithm not accepted".into());
}

let jwk = headers.jwk().cloned().ok_or("no jwk")?.bind_expected(alg)?;

// The JWK Thumbprint, for example for `cnf.jkt` (RFC 7638).
let jkt = jwk.thumbprint();

headers.verify(&jwk)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

This is the structure of a DPoP proof (RFC 9449 §4.3). DPoP claims and replay protection are
implemented by the application.

### Inspect a token before verifying it

The header and payload can be read before verification. They are typed `Unverified` until the
signature is verified. Use them to select the key only.

```rust
use kauthnz_jose::key::Key;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::key::Secret;

let key = Key::<Secret<Hs256>>::generate()?;

let token = Jws::signer()
    .compact()
    .headers()
    .kid("2026-12")
    .payload("{}")
    .sign(&key)?;

let compact = Jws::verifier(&token).compact()?;

// `Payload<Unverified>`.
let peeked = compact.payload().as_bytes().len();

let headers = compact.headers();

// `Header<Unverified>`.
assert_eq!(headers.kid(), Some("2026-12"));

let jws = headers.verify(&key)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Sign with an external key (HSM, KMS)

`Signer` is a public trait. The crate checks its output: a signature with the wrong length for the
algorithm, such as a DER-encoded ECDSA signature, is rejected, and the returned `kid` is
validated. `Verifier` is sealed and cannot be implemented outside the crate.

```rust
use kauthnz_jose::key::Key;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwa::Es256;

use kauthnz_jose::jws::Signer;

use kauthnz_jose::key::Private;

use kauthnz_jose::jws::SignerErrors;

use kauthnz_jose::jwa::SigningAlgorithm;

/// A KMS client. A local key replaces the remote call in this example.
struct Kms {
    key: Key<Private<Es256>>,
}

impl Signer for Kms {
    fn alg(&self) -> SigningAlgorithm {
        SigningAlgorithm::Es256
    }

    fn kid(&self) -> Option<&str> {
        Some("kms-2026-12")
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        // `R‖S`, 64 bytes for ES256 (RFC 7518 §3.4).
        self.key.sign(signing_input)
    }
}

let kms = Kms {
    key: Key::<Private<Es256>>::generate()?,
};

let token = Jws::signer().compact().payload("{}").sign(&kms)?;

let headers = Jws::verifier(&token).compact()?.headers();

assert_eq!(headers.kid(), Some("kms-2026-12"));

headers.verify(&kms.key.public())?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

## JWT

### Issue a JWT

```rust
use std::time::Duration;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwt::Jwt;

use kauthnz_jose::jwt::JwtId;

use kauthnz_jose::jwa::Es256;

use kauthnz_jose::jwt::Issuer;

use kauthnz_jose::jwt::Subject;

use kauthnz_jose::key::Private;

use kauthnz_jose::jwt::Audience;

use kauthnz_jose::jws::TokenType;

struct AccessToken;

impl TokenType for AccessToken {
    const TYP: &'static str = "at+jwt";
}

let signer = Jwk::<Private<Es256>>::generate()?;

// `alg` and `kid` come from the key. `iat` is the current time; `exp` is computed from it.
let token = Jwt::signer()
    .headers()
    .typ::<AccessToken>()
    .claims()
    .issuer(Issuer::new("https://as.example")?)
    .subject(Subject::new("user-42")?)
    .audience(Audience::single("https://rs.example")?)
    .expires_in(Duration::from_secs(300))?
    .jwt_id(JwtId::new("b6f1c3e0-7d2a")?)
    .extra("scope", "orders:read orders:write")?
    .sign(&signer)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Registered claims have their own types (`Issuer`, `Subject`, `Audience`, `JwtId`), validated on
creation. A StringOrURI value that contains `:` must be a URI (RFC 7519 §2). Extra claims cannot use
registered names.

### Verify a JWT

All checks run before the signature is verified.

```rust
use std::time::Duration;

use kauthnz_jose::key::Key;

use kauthnz_jose::jwt::Jwt;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::key::Secret;

use kauthnz_jose::jwt::Issuer;

use kauthnz_jose::jwt::Audience;

use kauthnz_jose::jwt::NumericDate;

use kauthnz_jose::jwt::JwtVerificationErrors;

use kauthnz_jose::jwt::ClaimsExpectationErrors;

let key = Key::<Secret<Hs256>>::generate()?;

let token = Jwt::signer()
    .claims()
    .issuer(Issuer::new("https://as.example")?)
    .audience(Audience::single("https://rs.example")?)
    .expires_in(Duration::from_secs(60))?
    .sign(&key)?;

let jwt = Jwt::verifier(&token)?
    .claims()
    .issuer(Issuer::new("https://as.example")?)
    // The token's `aud` must contain at least one of these values.
    .audience(Audience::many(["https://rs.example", "https://api.example"])?)
    // Clock skew tolerance: whole seconds, 300 at most.
    .leeway(Duration::from_secs(30))?
    .headers()
    .verify(&key)?;

// A token with an `iss` is rejected when no issuer is expected.
let unchecked = Jwt::verifier(&token)?
    .claims()
    .audience(Audience::single("https://rs.example")?)
    .headers()
    .verify(&key);

assert_eq!(
    unchecked.err(),
    Some(JwtVerificationErrors::Claims(ClaimsExpectationErrors::IssNotExpected))
);

// `at` replaces the system clock, for example in tests.
let exp = jwt.claims().exp().ok_or("no exp")?;

let expired = Jwt::verifier(&token)?
    .claims()
    .issuer(Issuer::new("https://as.example")?)
    .audience(Audience::single("https://rs.example")?)
    .at(NumericDate::new(exp.as_secs())?)
    .headers()
    .verify(&key);

assert_eq!(
    expired.err(),
    Some(JwtVerificationErrors::Claims(ClaimsExpectationErrors::Expired))
);
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Deserialize claims into a custom type

```rust
use serde::Deserialize;

use kauthnz_jose::key::Key;

use kauthnz_jose::jwt::Jwt;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::key::Secret;

use kauthnz_jose::jwt::Subject;

use kauthnz_jose::jwt::Audience;

#[derive(Deserialize)]
struct AccessToken {
    sub: String,

    #[serde(rename = "companyId")]
    company_id: String,
}

let key = Key::<Secret<Hs256>>::generate()?;

let token = Jwt::signer()
    .claims()
    .subject(Subject::new("alice")?)
    .audience(Audience::single("https://rs.example")?)
    .extra("companyId", "acme-42")?
    .sign(&key)?;

// Claims that do not deserialize into the type reject the token before the signature check.
let jwt = Jwt::verifier(&token)?
    .claims()
    .audience(Audience::single("https://rs.example")?)
    .headers()
    .verify_as::<AccessToken>(&key)?;

assert_eq!(jwt.claims().company_id, "acme-42");
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Require a token type

`typ` prevents one kind of token from being accepted as another (RFC 8725 §3.11), for example an
ID Token where an access token is expected.

```rust
use std::time::Duration;

use kauthnz_jose::key::Key;

use kauthnz_jose::jwt::Jwt;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::key::Secret;

use kauthnz_jose::jws::TokenType;

use kauthnz_jose::jws::HeaderRequirementErrors;

struct AccessToken;

impl TokenType for AccessToken {
    const TYP: &'static str = "at+jwt";
}

let key = Key::<Secret<Hs256>>::generate()?;

// A token without `typ`.
let id_token = Jwt::signer()
    .claims()
    .expires_in(Duration::from_secs(60))?
    .sign(&key)?;

let required = Jwt::verifier(&id_token)?
    .claims()
    .headers()
    .typ::<AccessToken>();

assert_eq!(required.err(), Some(HeaderRequirementErrors::TypMissing));
# Ok::<(), Box<dyn std::error::Error>>(())
```

## End-to-end examples

The integration tests use the public API only:

- [`tests/jwt/access_token.rs`](https://github.com/KAuthNZ/jose/blob/main/tests/jwt/access_token.rs):
  issues and verifies an access token under every algorithm. Keys are generated, published with
  the next key, stored and read back. The `kid` selects the key; the algorithm comes from
  configuration.
- [`tests/jwk/key_lifecycle.rs`](https://github.com/KAuthNZ/jose/blob/main/tests/jwk/key_lifecycle.rs):
  rotates a key, publishes the public key, stores and reads back the private key. A key stored
  for one algorithm cannot be read back for another.
- [`tests/jwk/jwks_lifecycle.rs`](https://github.com/KAuthNZ/jose/blob/main/tests/jwk/jwks_lifecycle.rs):
  selects keys of three algorithms by `kid`, keeps the previous key after a rotation, skips an
  unreadable key, and rejects a published set that contains a private key.
- [`tests/jws/embedded_jwk.rs`](https://github.com/KAuthNZ/jose/blob/main/tests/jws/embedded_jwk.rs):
  signs with a runtime-bound key that embeds its public key, as in a DPoP proof, under every
  algorithm. The verifier accepts the header `alg` only from an allowlist, binds the embedded key,
  and checks the `kid` and the thumbprint.

## ML-DSA (experimental)

```toml
[dependencies]
kauthnz-jose = { version = "0.1", features = ["ml-dsa"] }
```

ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204), as defined for JOSE by RFC 9964, with AKP keys:

```json
{"kty":"AKP","alg":"ML-DSA-44","pub":"<1312 bytes, base64url>","priv":"<32-byte seed>"}
```

- `alg` is required, because AKP key material does not identify the algorithm. The thumbprint
  includes it (RFC 9964 §3, §6).
- `priv` is the seed and must match `pub` (RFC 9964 §7.4). `pub` is 1312, 1952 or 2592 bytes.
- Signing is hedged (fresh randomness per signature), pure ML-DSA with an empty context.
  Signatures with a non-empty context are rejected.
- Signature sizes: 2420, 3309 and 4627 bytes.
- Disabled by default: the `ml-dsa` crate it depends on has not been audited.

## Supported algorithms

| `alg` | Key | Marker | Specification | Notes |
|---|---|---|---|---|
| HS256, HS384, HS512 | `oct` | `Hs256`… | RFC 7518 §3.2 | Secret at least as long as the hash |
| RS256, RS384, RS512 | `RSA` | `Rs256`… | RFC 7518 §3.3 | |
| PS256, PS384, PS512 | `RSA` | `Ps256`… | RFC 7518 §3.5 | |
| ES256, ES384, ES512 | `EC` P-256, P-384, P-521 | `Es256`… | RFC 7518 §3.4 | `R‖S` of fixed size, not DER |
| Ed25519 | `OKP` Ed25519 | `Ed25519` | RFC 8037, RFC 9864 | `EdDSA` is read as `Ed25519` |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | `AKP` | `MlDsa44`… | RFC 9964 | `ml-dsa` feature |

ES256K (RFC 8812) and Ed448 are recognized but not implemented: binding to them returns
`BindErrors::Unsupported`. `none` is not supported.

## Backends

| Feature | |
|---|---|
| `rust_crypto` (default) | Signs and verifies with the RustCrypto crates. |
| `aws-lc-rs` | Signs and verifies with aws-lc. Requires `default-features = false`; the two backends cannot be enabled together. |

```toml
[dependencies]
kauthnz-jose = { version = "0.1", default-features = false, features = ["aws-lc-rs"] }
```

With either backend, keys are parsed and validated by the RustCrypto crates, so both backends
reject the same keys. With `aws-lc-rs`, each key is passed to aws-lc once, when it is created.

ECDSA signatures are deterministic (RFC 6979) with `rust_crypto`. With `aws-lc-rs`, the nonce is
hedged: random, mixed with a hash of the key and the message. RFC 8725bis §3.2 allows this where
RFC 6979 is not reasonably implementable.

## Optional features

| Feature | |
|---|---|
| `ml-dsa` | AKP keys and ML-DSA-44, ML-DSA-65, ML-DSA-87 (RFC 9964). See [ML-DSA (experimental)](#ml-dsa-experimental). |
| `x509` | The `x5c` member of public JWKs (RFC 7517 §4.7), for self-signed certificates as in RFC 8705 §2.2. Each certificate must be strict DER, the key of the first certificate must equal the JWK key, and `x5t#S256`, if present, must match. Certificate chains are not validated against a trust anchor. |

## Error types

Each operation returns its own error type. Errors are at most two levels deep, for example
`JwtVerificationErrors::Claims(ClaimsExpectationErrors::Expired)`.

| Operation | Error type |
|---|---|
| Create or generate a key | `KeyErrors`, `GenerateErrors` |
| Read a JWK | `JwkErrors` |
| Bind a JWK | `BindErrors` |
| Read, query or publish a JWK Set | `JwkSetErrors`, `GetErrors`, `PublishErrors` |
| Sign a JWS | `SigningErrors` |
| Read a JWS | `CompactErrors` |
| Require `typ`, `cty` or extensions | `HeaderRequirementErrors` |
| Verify a JWS | `VerificationErrors` |
| Sign, read and verify a JWT | `JwtSigningErrors`, `JwtReadErrors`, `JwtVerificationErrors` |

Errors describe the key or the token, not the backend. They are plain enums and contain no text
from the token.

## Security

### Rejected attacks

Each row is covered by a test in the [`tests`](https://github.com/KAuthNZ/jose/tree/main/tests)
directory. Algorithm attacks are tested in every serialization, with typed keys, typed JWKs and
runtime-bound keys.

| Attack | Result | Test |
|---|---|---|
| `alg: none`, any spelling, with or without a signature | Rejected when read | `tests/jws/header.rs` |
| `alg` in a different case (`hs256`) | Rejected when read: names are case-sensitive | `tests/jws/header.rs` |
| RSA/HMAC confusion (McLean, CVE-2015-9235, CVE-2022-29217) | `AlgMismatch`, before the signature check | `tests/jws/confusion.rs` |
| A token signed with a public key, verified as HMAC | `AlgMismatch` | `tests/jws/confusion.rs` |
| Another algorithm of the same family in the header | `AlgMismatch` | `tests/jws/confusion.rs` |
| The same key under another algorithm (RFC 8725 §2.1) | `AlgMismatch` | `tests/jws/confusion.rs` |
| A wrong `alg` in a JWT with valid claims | `AlgMismatch`, before the claims check | `tests/jwt/confusion.rs` |
| A key supplied by the token in `jwk`, `jku`, `x5u`, `x5c` or `x5t` (CVE-2018-0114) | Ignored: only the caller's key verifies | `tests/jws/header.rs` |
| An injection payload in `kid`, such as SQL or a path (RFC 8725 §3.10) | Treated as opaque data. A `kid` with NUL or a line break is rejected when read | `tests/jws/header.rs` |
| A registered header parameter set as a custom parameter | Rejected when signing | `tests/jws/header.rs` |
| Duplicate members, in any order or spelling, at any depth | Rejected | `tests/jws/header.rs`, `tests/jwt/claims.rs` |
| Non-strict JSON (RFC 7515 §10.12), or JSON not in UTF-8 | Rejected when read | `tests/jws/header.rs`, `tests/jwt/claims.rs` |
| Names that differ only by Unicode normalization (`é` and `e` + U+0301) | Compared byte by byte, not normalized | `tests/jws/header.rs` |
| Numbers too large for any numeric type | Accepted or rejected, no panic | `tests/jws/header.rs` |
| `zip` or PBES2 members in a JWS | Ignored: nothing is decompressed or iterated | `tests/jws/header.rs` |
| JSON Serialization, a JWE or a nested JWT where a compact JWS or JWT is expected | Rejected when read | `tests/jws/format.rs`, `tests/jwt/format.rs` |
| An `iss` array that contains the real issuer | Rejected | `tests/jwt/claims.rs` |
| A registered claim of the wrong type | Rejected, not treated as absent | `tests/jwt/claims.rs` |
| An `aud` that does not match, or an `aud` when none is expected (RFC 7519 §4.1.3) | Rejected | `tests/jwt/audience.rs` |
| An ID Token where an access token is expected (RFC 8725 §3.11) | `typ` rejected | `tests/jwt/confusion.rs` |
| An Ed25519 signature with a small-order `R` | Rejected, as by a strict verifier | `tests/jws/ed25519.rs` |
| Bytes replaced, inserted, removed, truncated, swapped or repeated; random strings | Rejected, no panic | `tests/jws/token.rs` |

### Input validation

Size limits, checked before decoding:

| Input | Limit |
|---|---|
| Token | 64 KiB |
| Protected header | 16 KiB of JSON |
| JWK | 16 KiB |
| JWK Set | 128 KiB and 32 keys, counted before any key is read |
| `kid` | 256 bytes |
| Extra claim nesting | 126 levels |
| RSA modulus | 4096 bits. Larger moduli make verification a denial-of-service vector (CVE-2023-29409). |

Encodings:

- base64url: no padding, canonical encoding only (unused bits must be zero), so a signature cannot
  be re-encoded into a second valid token. Secret members are decoded in constant time.
- JSON: strict (RFC 7515 §10.12), UTF-8 only. Comments, trailing commas, single quotes, `NaN`,
  leading zeros, raw control characters and lone surrogates are rejected. A duplicate name at any
  depth rejects the whole input.
- Custom header parameter names and extra claim names: visible ASCII only. Control characters,
  U+202E (which displays `pxe` as `exp`), zero-width characters and homoglyphs are rejected.

Keys:

- RSA: modulus of 2048 to 4096 bits; public exponent 65537 only (no `e = 3`, Bleichenbacher 2006);
  ROCA moduli rejected (CVE-2017-15361), including generated keys; multi-prime keys (`oth`)
  rejected. `dp`, `dq` and `qi` are recomputed and compared in constant time.
- EC: P-256, P-384 and P-521. The point must be on the curve, `d` must match the point, and each
  coordinate must be exactly the field size.
- Ed25519: canonical public keys only, not of small or mixed order. The seed must match `x`.
- HMAC: secret at least as long as the hash: 32, 48 or 64 bytes.
- ML-DSA: exact key lengths per parameter set. The seed must match `pub` (RFC 9964 §7.4).
- A public JWK with any private member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k`, `priv`, `oth`) is
  rejected, not stripped. A JWK with an unknown `alg` is rejected. `use`, `key_ops` and `alg`
  must be consistent; this is stricter than the SHOULD NOT of RFC 7517 §4.3.
- Private and secret keys do not implement `Clone`, `Debug` or `PartialEq`. They are copied with
  `duplicate()`, and every copy is zeroized on drop.

JWK Sets:

- A published set with a private member in any key is rejected before any key is read.
- With two or more keys, every key must have a distinct `kid`.
- A token without `kid` matches a key only if the set has exactly one key.

Headers:

- `crit` must list at least one name, with no registered names, no duplicates, and each name
  present in the header. Undeclared extensions reject the token.
- `b64: false` requires `b64` in `crit` and is accepted on detached payloads only.
- Received `jku`, `x5u` and `x5c` are never fetched. A received `jwk` is validated as a public JWK
  and never used to verify. `jku` and `x5u` are written only as `https://` URLs.

JWT:

- NumericDate: an integer from 0 to 9999-12-31. `1.5`, `1e9` and negative values are rejected.
- A registered claim of the wrong type rejects the token.
- `iss`, `sub`, `jti` and each `aud` value must not be empty. A StringOrURI value that contains
  `:` must be a URI (RFC 3986).

### Out of scope

- **Required claims other than `iss`, `sub` and `aud`.** `exp` and `nbf` are checked when present,
  but their presence is not required. Profiles that require them, such as RFC 9068 for `exp`, must
  check the verified claims.
- **ECDSA signature uniqueness.** RFC 7518 §3.4 only constrains the width of `S`, so both `S` and
  `n − S` verify. Do not use a JWS signature as an identifier.
- **Certificate trust.** `x5c` is checked against the JWK key, not against a trust anchor.
- **Key fetching and caching.** JWK Sets are read from bytes. Fetching `jwks_uri` and caching are
  the application's responsibility.
- **Protocols.** DPoP, ID Tokens and client assertions, including nonces and replay protection,
  are implemented by the application.

### Reporting a vulnerability

Use GitHub private vulnerability reporting:
<https://github.com/KAuthNZ/jose/security/advisories/new>. Do not open a public issue.

## Test vectors

### RFC test vectors

| Vectors | Coverage |
|---|---|
| RFC 7515 Appendix A | HS256 and RS256 tokens signed and verified; ES256 token verified |
| RFC 7797 §4.1 | Unencoded payload |
| RFC 8037 Appendix A | Ed25519 key, public key, thumbprint and signature |
| RFC 8032 §7.1 | Ed25519 signatures |
| RFC 6979 A.2.5 to A.2.7 | Deterministic ECDSA over P-256, P-384 and P-521, `rust_crypto` only |
| RFC 7517 Appendix A | Public, private and symmetric JWKs |
| RFC 7638 §3.1 | JWK Thumbprint |
| RFC 9964 Appendix A | ML-DSA keys, `ml-dsa` feature |
| RFC 7516 Appendix A | JWEs, rejected where a JWT is expected |
| RFC 7517 Appendix B, RFC 9881 Appendix C, RFC 8410 §10.2 | Certificates in `x5c`, `x509` feature |

### Wycheproof

[C2SP/wycheproof](https://github.com/C2SP/wycheproof) at commit `a3d5d14` (2026-10-23), run
against both backends: ECDSA P-256, P-384 and P-521; Ed25519; HMAC; RSA PKCS #1 v1.5 and PSS;
ML-DSA; JSON Web Signature; JSON Web Key. Results marked *acceptable* by Wycheproof are treated as
invalid.

Differences from Wycheproof:

| Wycheproof | This crate | Reason |
|---|---|---|
| HMAC keys shorter than the hash, truncated tags: valid | Rejected | RFC 7518 §3.2 |
| PSS salt of 32 bytes with SHA-512: valid | Rejected | RFC 7518 §3.5: salt length equals hash length |
| ML-DSA signatures with a context: valid | Rejected | RFC 9964 §5 |
| Ed25519 keys of small or mixed order: acceptable | Rejected when read | Not valid public keys |
| PKCS #1 v1.5 without `NULL` in DigestInfo: acceptable | Rejected | One encoding per signature |
| JWS 346 and 350 (RFC 7520 Figure 20): valid | Rejected | The token is PS384 and its JWK declares PS256 (RFC 8725 §3.1) |
| JWS 347 and 351: valid | Rejected when read | The JWK declares `ES521`, which is not registered |
| JWS 372 and 373: valid | Rejected | `?` is not a base64url character (RFC 7515 §2) |
| JWS 367 and 370: invalid | Accepted | No padding is present; each equals test 357, which is valid |
| JWK 4: invalid | Accepted | The second secret is not canonical base64url and is skipped; the remaining key signed the token |

### Mutation tests

`tests/jws/token.rs` mutates tokens of every key family and serialization thousands of times and
passes random strings to every reader. Every mutated token is rejected and no input panics. There
are no `cargo-fuzz` targets yet.

## Development checks

```sh
cargo fmt --check

# Both backends, with and without the optional features.
cargo clippy --all-targets --features ml-dsa,x509 -- -D warnings
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --no-default-features --features aws-lc-rs,ml-dsa,x509 -- -D warnings
cargo clippy --all-targets --no-default-features --features aws-lc-rs -- -D warnings

cargo test --features ml-dsa,x509
cargo test --no-default-features --features aws-lc-rs,ml-dsa,x509

RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --features ml-dsa,x509
```

The examples in this README are doctests and run with `cargo test`.

## Minimum supported Rust version

Rust 1.88.

## Versioning

The crate follows semantic versioning. Before 1.0, a minor version can contain breaking changes:
0.1 to 0.2 can break the API, 0.1.0 to 0.1.1 cannot. The changes of each version are in
[CHANGELOG.md](https://github.com/KAuthNZ/jose/blob/main/CHANGELOG.md).

Planned for 0.2: JWE and the JWS JSON Serialization.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](https://github.com/KAuthNZ/jose/blob/main/LICENSE-APACHE))
- MIT license ([LICENSE-MIT](https://github.com/KAuthNZ/jose/blob/main/LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without
any additional terms or conditions.
