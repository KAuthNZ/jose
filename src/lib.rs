#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(all(feature = "rust_crypto", feature = "aws-lc-rs"))]
compile_error!(
    "`rust_crypto` and `aws-lc-rs` are two backends, one or the other: to sign and verify with \
     aws-lc, turn `rust_crypto` off with `default-features = false`"
);

#[cfg(not(any(feature = "rust_crypto", feature = "aws-lc-rs")))]
compile_error!(
    "no backend to sign and verify with: turn on `rust_crypto`, the default, or `aws-lc-rs`"
);

mod json;

mod header;

mod base64url;

pub mod key;

pub mod jwa;

pub mod jwk;

pub mod jws;

pub mod jwt;
