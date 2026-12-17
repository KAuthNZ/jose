/// The claims of a JWT on the side `D` names, as [`HeaderBuilder`](crate::header::HeaderBuilder)
/// is its header. When [`Verifying`](crate::jwt::Verifying): what came, to read, and what you
/// expect of it.
#[derive(Debug)]
pub struct ClaimsBuilder<D>(D);

impl<D> ClaimsBuilder<D> {
    pub(crate) fn new(target: D) -> Self {
        Self(target)
    }

    pub(crate) fn target(&self) -> &D {
        &self.0
    }

    pub(crate) fn target_mut(&mut self) -> &mut D {
        &mut self.0
    }

    pub(crate) fn into_target(self) -> D {
        self.0
    }
}
