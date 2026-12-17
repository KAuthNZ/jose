use crate::jwt::Claims;

use crate::jws::Header;

use crate::jws::Verified;

/// A JWT whose signature your key checked and whose claims are what you expected: the header and
/// the claims are the ones it signed. `C` its claims as this crate reads them, or as the type of
/// yours they were verified as (`verify_as`).
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedJwt<C = Claims<Verified>> {
    header: Header<Verified>,

    claims: C,
}

impl<C> VerifiedJwt<C> {
    pub(crate) fn new(header: Header<Verified>, claims: C) -> Self {
        Self { header, claims }
    }

    pub fn header(&self) -> &Header<Verified> {
        &self.header
    }

    pub fn claims(&self) -> &C {
        &self.claims
    }

    pub fn into_claims(self) -> C {
        self.claims
    }
}
