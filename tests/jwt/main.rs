//! JWT through its public API: a tenant's access token end to end, and tests written as an
//! attacker, one file for what each attacks. Each one builds a JWT meant to be accepted when it
//! should not be, signed with a real key so that a refusal proves the rule did it, and is named
//! after the known attack on a JWT library it repeats.

mod claims;

mod format;

mod support;

mod audience;

mod confusion;

mod access_token;
