use crate::key::Key;

use crate::jwa::Es256;

use crate::jwa::Hs256;

use crate::key::Public;

use crate::key::Secret;

use crate::jwa::Ed25519;

use crate::key::Private;

use crate::jwk::key::Jwk;

use super::JwkBuildErrors;

use crate::jwk::fit::FitErrors;

use crate::jwk::members::KeyOp;

use crate::jwk::members::KidErrors;

use crate::jwk::members::KeyOpsErrors;

use crate::jwk::thumbprint::Thumbprint;

use crate::jwk::members::CoherenceErrors;

use crate::jwk::members::KeyMetadataErrors;

const DOES_NOT_FIT: JwkBuildErrors = JwkBuildErrors::Fit(FitErrors::KeyOpsAndKey);

fn private() -> Key<Private<Es256>> {
    Key::generate().unwrap()
}

fn public() -> Key<Public<Es256>> {
    private().public()
}

fn secret() -> Key<Secret<Hs256>> {
    Key::generate().unwrap()
}

#[test]
fn a_kid_is_judged_as_a_read_one() {
    assert_eq!(
        Jwk::from_key(private()).set_kid("").build().err(),
        Some(JwkBuildErrors::Kid(KidErrors::Empty))
    );

    assert_eq!(
        Jwk::from_key(private()).set_kid(" 2026-11").build().err(),
        Some(JwkBuildErrors::Kid(KidErrors::SpaceAtEdge))
    );

    let jwk = Jwk::from_key(private()).set_kid("2026-11").build().unwrap();

    assert_eq!(jwk.kid(), Some("2026-11"));
}

#[test]
fn a_kid_of_the_thumbprint_is_the_one_of_the_key_built() {
    let jwk = Jwk::from_key(private())
        .set_kid(Thumbprint::of)
        .build()
        .unwrap();

    assert_eq!(jwk.kid(), Some(jwk.thumbprint().to_string().as_str()));

    let jwk = Jwk::from_key(public())
        .set_kid(Thumbprint::of)
        .build()
        .unwrap();

    assert_eq!(jwk.kid(), Some(jwk.thumbprint().to_string().as_str()));
}

#[test]
fn an_operation_set_twice_is_refused_as_when_read() {
    assert_eq!(
        Jwk::from_key(private())
            .set_key_ops(&[KeyOp::Sign, KeyOp::Sign])
            .build()
            .err(),
        Some(JwkBuildErrors::Metadata(KeyMetadataErrors::KeyOps(
            KeyOpsErrors::Duplicate(KeyOp::Sign)
        )))
    );
}

// Against `alg`, not against a `use` nobody set.
#[test]
fn an_operation_of_another_algorithm_is_refused_by_the_algorithm() {
    for key_ops in [&[KeyOp::Encrypt][..], &[KeyOp::Verify, KeyOp::WrapKey]] {
        assert_eq!(
            Jwk::from_key(private()).set_key_ops(key_ops).build().err(),
            Some(JwkBuildErrors::Metadata(KeyMetadataErrors::Coherence(
                CoherenceErrors::KeyOpsAndAlg
            ))),
            "{key_ops:?}"
        );
    }
}

#[test]
fn a_public_key_declares_only_what_its_public_side_does() {
    let jwk = Jwk::from_key(public())
        .set_key_ops(&[KeyOp::Verify])
        .build()
        .unwrap();

    assert_eq!(
        jwk.key_ops.map(|ops| ops.ops().to_vec()),
        Some(vec![KeyOp::Verify])
    );

    for key_ops in [&[KeyOp::Sign][..], &[KeyOp::Sign, KeyOp::Verify]] {
        assert_eq!(
            Jwk::from_key(public()).set_key_ops(key_ops).build().err(),
            Some(DOES_NOT_FIT),
            "{key_ops:?}"
        );
    }
}

#[test]
fn a_private_key_and_a_secret_declare_either_side_or_both() {
    for key_ops in [
        &[KeyOp::Sign][..],
        &[KeyOp::Verify],
        &[KeyOp::Sign, KeyOp::Verify],
    ] {
        assert!(
            Jwk::from_key(private())
                .set_key_ops(key_ops)
                .build()
                .is_ok(),
            "{key_ops:?}"
        );

        assert!(
            Jwk::from_key(secret()).set_key_ops(key_ops).build().is_ok(),
            "{key_ops:?}"
        );
    }
}

#[test]
fn nothing_declared_is_refused_where_the_key_does_something() {
    assert_eq!(
        Jwk::from_key(public()).set_key_ops(&[]).build().err(),
        Some(DOES_NOT_FIT)
    );

    assert_eq!(
        Jwk::from_key(private()).set_key_ops(&[]).build().err(),
        Some(DOES_NOT_FIT)
    );

    assert_eq!(
        Jwk::from_key(secret()).set_key_ops(&[]).build().err(),
        Some(DOES_NOT_FIT)
    );
}

// What `build` takes, `read_public` takes: both judge by the same rules.
#[test]
fn what_is_built_and_published_is_read_back_the_same() {
    let published = Jwk::from_key(public())
        .set_kid("2026-11")
        .set_key_ops(&[KeyOp::Verify])
        .build()
        .unwrap()
        .to_public_json();

    let read = Jwk::read_public(published.as_bytes())
        .unwrap()
        .bind::<Es256>()
        .unwrap();

    assert_eq!(read.to_public_json(), published);

    let published = Jwk::from_key(Key::<Private<Ed25519>>::generate().unwrap())
        .set_kid("2026-12")
        .set_key_ops(&[KeyOp::Sign])
        .build()
        .unwrap()
        .to_public_json();

    let read = Jwk::read_public(published.as_bytes())
        .unwrap()
        .bind::<Ed25519>()
        .unwrap();

    assert_eq!(read.to_public_json(), published);
}
