/// A JWS on one of its two sides, which `D` names: [`Signing`](crate::jws::Signing), made from
/// nothing, or [`Verifying`](crate::jws::Verifying), the token received, untouched. Each side
/// chooses its serialization first; none of the steps of the other is ever there.
#[derive(Debug)]
pub struct JwsBuilder<D>(D);

impl<D> JwsBuilder<D> {
    pub(crate) fn new(side: D) -> Self {
        Self(side)
    }

    pub(crate) fn into_side(self) -> D {
        self.0
    }
}
