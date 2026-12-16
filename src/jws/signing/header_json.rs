use std::collections::BTreeMap;

use base64ct::Base64;

use base64ct::Encoding as _;

use crate::jwk::Kid;

use crate::json::Member;

use crate::base64url::encode;

use crate::jwk::PublicMembers;

use crate::json::write_members;

use crate::jwa::SigningAlgorithm;

use crate::header::ProtectedHeader;

use crate::header::ExtraParamErrors;

use super::signing_errors::SigningErrors;

/// The protected header as it is signed: the caller's, checked first, `alg`, the one of the key,
/// `kid`, the caller's or else the one of the key (RFC 7515 §4.1.4), `jwk`, its public key when
/// asked for (RFC 7515 §4.1.3), and `b64`, the one of the payload as it is signed. In the order of
/// the names: the members of a JSON object have none of their own (RFC 8259 §4).
pub(crate) fn header_json(
    alg: SigningAlgorithm,
    kid: Option<&str>,
    jwk: Option<&PublicMembers>,
    b64: bool,
    header: &ProtectedHeader,
) -> Result<String, SigningErrors> {
    header.validate::<SigningErrors>()?;

    // The key's own is held to the rules of the caller's: a signer of yours can answer any text.
    let kid = match header.kid.as_deref() {
        Some(kid) => Some(kid),

        None => match kid {
            Some(kid) => Kid::read(kid.to_owned()).map(|_| Some(kid))?,

            None => None,
        },
    };

    // Standard base64, not base64url (RFC 7515 §4.1.6).
    let x5c = header.x5c.as_ref().map(|chain| {
        chain
            .iter()
            .map(|der| Base64::encode_string(der))
            .collect::<Vec<_>>()
    });

    let x5t = header.x5t.map(|thumbprint| encode(&thumbprint));

    let x5t_s256 = header.x5t_s256.map(|thumbprint| encode(&thumbprint));

    let texts = [
        ("alg", Some(alg.name())),
        ("typ", header.typ),
        ("cty", header.cty),
        ("kid", kid),
        ("jku", header.jku.as_deref()),
        ("x5u", header.x5u.as_deref()),
        ("x5t", x5t.as_deref()),
        ("x5t#S256", x5t_s256.as_deref()),
    ];

    let mut members: BTreeMap<&str, Member<'_>> = texts
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| (name, Member::Text(value))))
        .collect();

    if let Some(chain) = &x5c {
        members.insert(
            "x5c",
            Member::List(chain.iter().map(String::as_str).collect()),
        );
    }

    if let Some(jwk) = jwk {
        members.insert("jwk", Member::Object(jwk.iter().collect()));
    }

    let mut crit = Vec::new();

    // `true` is the default and is never written (RFC 7797 §3). `false` goes in `crit` as well,
    // so that whoever does not know `b64` refuses the JWS instead of misreading it (§6).
    if !b64 {
        members.insert("b64", Member::Bool(false));

        crit.push("b64");
    }

    crit.extend(header.crit.iter().copied());

    if !crit.is_empty() {
        members.insert("crit", Member::List(crit));
    }

    for (name, value) in &header.extra {
        // `validate` already refused a reserved or repeated name; a map overwrites without a word.
        if members.insert(name, Member::Text(value)).is_some() {
            return Err(ExtraParamErrors::Duplicate(name).into());
        }
    }

    Ok(write_members(&members))
}
