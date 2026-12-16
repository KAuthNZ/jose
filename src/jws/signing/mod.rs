mod mode;

mod signer;

#[cfg(feature = "ml-dsa")]
mod ml_dsa;

mod compact;

mod backends;

mod bound_jwk;

mod header_json;

mod jws_signing;

#[cfg(feature = "ml-dsa")]
mod watched_rng;

mod signed_parts;

mod signer_errors;

mod signature_len;

mod signing_errors;

mod signed_payload;

mod compact_detached;

mod any_bound_secret;

mod any_bound_private;

mod unencoded_detached;

#[cfg(test)]
mod tests;

#[cfg(test)]
#[cfg(feature = "ml-dsa")]
mod ml_dsa_tests;

pub use signer::Signer;

pub use mode::CompactJws;

pub use compact::ForCompact;

pub use compact::CompactSigning;

pub use compact::CompactBuilder;

pub use jws_signing::Signing;

pub use mode::CompactDetachedJws;

pub use mode::UnencodedDetachedJws;

pub use signer_errors::SignerErrors;

pub use signing_errors::SigningErrors;

pub use compact_detached::ForCompactDetached;

pub use compact_detached::CompactDetachedSigning;

pub use compact_detached::CompactDetachedBuilder;

pub use unencoded_detached::ForUnencodedDetached;

pub use unencoded_detached::UnencodedDetachedSigning;

pub use unencoded_detached::UnencodedDetachedBuilder;
