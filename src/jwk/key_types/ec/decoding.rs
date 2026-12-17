use zeroize::Zeroizing;

use elliptic_curve::FieldBytes;

use elliptic_curve::CurveArithmetic;

use crate::base64url;

use super::errors::EcErrors;

/// The coordinate `name`, `x` or `y`, as it came in the JWK: unpadded, canonical base64url of
/// exactly the size of the field of `C`, leading zeros kept (RFC 7518 §6.2.1.2, §6.2.1.3).
pub(super) fn coordinate<C>(value: &str, name: &'static str) -> Result<FieldBytes<C>, EcErrors>
where
    C: CurveArithmetic,
{
    let bytes = base64url::decode(value).map_err(|_| EcErrors::InvalidEncoding(name))?;

    FieldBytes::<C>::try_from(bytes.as_slice()).map_err(|_| EcErrors::InvalidLength(name))
}

/// `d` as a coordinate (RFC 7518 §6.2.2.1), decoded into a buffer wiped on drop.
pub(super) fn d<C>(d: &str) -> Result<Zeroizing<FieldBytes<C>>, EcErrors>
where
    C: CurveArithmetic,
{
    let len = base64url::decoded_len(d.len()).map_err(|_| EcErrors::InvalidEncoding("d"))?;

    let mut bytes = Zeroizing::new(vec![0u8; len]);

    base64url::decode_into(d, &mut bytes).map_err(|_| EcErrors::InvalidEncoding("d"))?;

    let source =
        <&FieldBytes<C>>::try_from(bytes.as_slice()).map_err(|_| EcErrors::InvalidLength("d"))?;

    // Copied into its own wiped buffer, never by value: field bytes moved out would leave a copy
    // of the secret behind.
    let mut scalar = Zeroizing::new(FieldBytes::<C>::default());

    scalar.copy_from_slice(source);

    Ok(scalar)
}
