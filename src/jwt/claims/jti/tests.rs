use super::JwtId;

use super::JtiErrors;

#[test]
fn an_empty_jti_is_refused() {
    assert_eq!(JwtId::new(""), Err(JtiErrors::Empty));
}
