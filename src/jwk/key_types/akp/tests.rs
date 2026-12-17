use crate::base64url;

use super::AkpErrors;

use super::AkpPublicKey;

use super::AkpPrivateKey;

use super::super::classification::ClassificationErrors;

fn akp(error: AkpErrors) -> ClassificationErrors {
    ClassificationErrors::Akp(error)
}

/// `member` with its last character changed from `A` to `B`: the same length, but bits base64url
/// leaves at zero are set.
fn not_canonical(member: &str) -> String {
    format!("{}B", member.strip_suffix('A').unwrap())
}

/// RFC 7515 §2: unpadded and canonical, `pub` and `priv` alike.
#[test]
fn a_member_that_is_not_canonical_base64url_is_refused() {
    let public = base64url::encode(&[0u8; 1312]);

    let private = base64url::encode(&[0u8; 32]);

    for changed in [
        format!("{public}="),
        not_canonical(&public),
        public.replacen('A', "+", 1),
    ] {
        assert_eq!(
            AkpPublicKey::read(&changed).err(),
            Some(akp(AkpErrors::InvalidEncoding("pub")))
        );

        assert_eq!(
            AkpPrivateKey::read(&changed, &private).err(),
            Some(akp(AkpErrors::InvalidEncoding("pub")))
        );
    }

    for changed in [
        format!("{private}="),
        not_canonical(&private),
        private.replacen('A', "/", 1),
    ] {
        assert_eq!(
            AkpPrivateKey::read(&public, &changed).err(),
            Some(akp(AkpErrors::InvalidEncoding("priv")))
        );
    }
}

/// Read whatever their length: which algorithms take a `pub` of that length is decided by fit,
/// and whether `priv` is of one, by the bind.
#[test]
fn pub_and_priv_are_read_whatever_their_length() {
    let public = base64url::encode(&[7u8; 5]);

    assert_eq!(AkpPublicKey::read(&public).unwrap().public_len(), 5);

    let private = AkpPrivateKey::read(&public, &base64url::encode(&[7u8; 3])).unwrap();

    assert_eq!(private.public_len(), 5);
}
