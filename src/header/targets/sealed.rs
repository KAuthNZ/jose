use crate::header::ProtectedHeader;

/// Lives apart from [`HeaderTarget`](super::HeaderTarget) because this module can't be named
/// from outside the crate: nobody else can add a target. The crate's own signing sides implement
/// it through `crate::header::targets::Sealed`, each holding the header it makes.
pub trait Sealed {
    fn header_mut(&mut self) -> &mut ProtectedHeader;
}
