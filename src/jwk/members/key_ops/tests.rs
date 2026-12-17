use super::KeyOp;

use super::KeyOps;

use super::KeyOpsErrors;

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn any_operation_alone_is_read() {
    for op in KeyOp::ALL {
        let ops = KeyOps::read(&names(&[op.name()])).unwrap();

        assert_eq!(ops.ops(), [op]);
    }
}

#[test]
fn which_operations_come_together_is_not_judged_here() {
    for list in [
        &["sign", "encrypt"][..],
        &["encrypt", "decrypt", "wrapKey", "unwrapKey"],
        &["deriveKey", "deriveBits"],
    ] {
        assert!(KeyOps::read(&names(list)).is_ok(), "{list:?}");
    }
}

#[test]
fn an_operation_out_of_the_registry_refuses_the_list() {
    for list in [
        &["verify", "Sign"][..],
        &["frobnicate"],
        &["sign", ""],
        &["verify "],
    ] {
        assert_eq!(
            KeyOps::read(&names(list)),
            Err(KeyOpsErrors::Unregistered),
            "{list:?}"
        );
    }
}

#[test]
fn an_operation_listed_twice_refuses_the_list() {
    assert_eq!(
        KeyOps::read(&names(&["verify", "sign", "verify"])),
        Err(KeyOpsErrors::Duplicate(KeyOp::Verify))
    );
}

#[test]
fn operations_already_named_are_held_to_the_same_rule() {
    let ops = KeyOps::from_ops(&[KeyOp::Verify, KeyOp::Sign]).unwrap();

    assert_eq!(ops.ops(), [KeyOp::Verify, KeyOp::Sign]);

    assert_eq!(
        KeyOps::from_ops(&[KeyOp::Verify, KeyOp::Sign, KeyOp::Verify]),
        Err(KeyOpsErrors::Duplicate(KeyOp::Verify))
    );

    assert!(KeyOps::from_ops(&[]).unwrap().ops().is_empty());
}

#[test]
fn the_public_side_keeps_what_it_does_and_turns_the_rest_into_its_counterpart() {
    let public_signature = [KeyOp::Verify];

    for (private, public) in [
        (&[KeyOp::Sign][..], &[KeyOp::Verify][..]),
        (&[KeyOp::Sign, KeyOp::Verify], &[KeyOp::Verify]),
        (&[KeyOp::Verify, KeyOp::Sign], &[KeyOp::Verify]),
        (&[KeyOp::Verify], &[KeyOp::Verify]),
    ] {
        let ops = KeyOps::from_ops(private)
            .unwrap()
            .public_side(&public_signature);

        assert_eq!(ops.ops(), public, "{private:?}");
    }

    let public_rsa_oaep = [KeyOp::Encrypt, KeyOp::WrapKey];

    let ops = KeyOps::from_ops(&[KeyOp::Decrypt, KeyOp::UnwrapKey])
        .unwrap()
        .public_side(&public_rsa_oaep);

    assert_eq!(ops.ops(), [KeyOp::Encrypt, KeyOp::WrapKey]);

    let ops = KeyOps::from_ops(&[KeyOp::DeriveKey, KeyOp::DeriveBits])
        .unwrap()
        .public_side(&[]);

    assert!(ops.ops().is_empty());
}

fn fits(declared: &[KeyOp], done: &[KeyOp]) -> bool {
    KeyOps::from_ops(declared).unwrap().fits(done)
}

#[test]
fn a_key_may_declare_part_or_all_of_what_it_does_and_nothing_else() {
    let signature = [KeyOp::Sign, KeyOp::Verify];

    assert!(fits(&[KeyOp::Verify], &signature));

    assert!(fits(&[KeyOp::Verify, KeyOp::Sign], &signature));

    assert!(!fits(&[KeyOp::Sign], &[KeyOp::Verify]));

    assert!(!fits(&[KeyOp::Verify, KeyOp::Encrypt], &signature));
}

#[test]
fn nothing_is_declared_only_by_a_key_that_does_nothing_of_its_own() {
    assert!(fits(&[], &[]));

    assert!(!fits(&[], &[KeyOp::Verify]));

    assert!(!fits(&[KeyOp::DeriveKey], &[]));
}
