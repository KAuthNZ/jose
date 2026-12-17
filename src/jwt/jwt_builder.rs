/// A JWT on one of its two sides, which `D` names: [`Signing`](crate::jwt::Signing), made from
/// nothing, or [`Verifying`](crate::jwt::Verifying), the token received and read. Each side has
/// its own steps; none of the other is ever there.
#[derive(Debug)]
pub struct JwtBuilder<D>(D);

impl<D> JwtBuilder<D> {
    pub(crate) fn new(side: D) -> Self {
        Self(side)
    }

    pub(crate) fn into_side(self) -> D {
        self.0
    }
}
