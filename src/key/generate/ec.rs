use p256::NistP256;

use p384::NistP384;

use p521::NistP521;

use getrandom::SysRng;

use ecdsa::EcdsaCurve;

use elliptic_curve::Generate;

use elliptic_curve::SecretKey;

use elliptic_curve::CurveArithmetic;

use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use super::super::Key;

use super::super::Private;

use super::generates::Generates;

use super::errors::GenerateErrors;

use super::super::material::EcCurvePrivateKey;

impl Generates for Private<Es256> {
    fn generated() -> Result<Key<Self>, GenerateErrors> {
        on_curve::<NistP256>().map(Key::from_held)
    }
}

impl Generates for Private<Es384> {
    fn generated() -> Result<Key<Self>, GenerateErrors> {
        on_curve::<NistP384>().map(Key::from_held)
    }
}

impl Generates for Private<Es512> {
    fn generated() -> Result<Key<Self>, GenerateErrors> {
        on_curve::<NistP521>().map(Key::from_held)
    }
}

/// A scalar the backend draws below the order of `C`, from the randomness of the system.
fn on_curve<C>() -> Result<EcCurvePrivateKey<C>, GenerateErrors>
where
    C: EcdsaCurve + CurveArithmetic,
{
    let d = SecretKey::<C>::try_generate_from_rng(&mut SysRng).map_err(|_| GenerateErrors::Rng)?;

    Ok(EcCurvePrivateKey::from_secret(d))
}
