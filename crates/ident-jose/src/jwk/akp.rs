use ident_base::{SecretBytes, b64url_decode};

use crate::key::{Private, Public};
use crate::sig::mldsa::{expands_to, private, public};
use crate::{Error, ErrorKind, SigningAlg};

fn malformed() -> Error {
    ErrorKind::Malformed.into()
}

// RFC 9964 3, 4 and 7
pub(crate) fn key(
    alg: Option<&str>,
    octets: Option<&str>,
    seed: Option<&str>,
) -> Result<(Public, Option<Private>), Error> {
    if alg.ok_or_else(malformed)? != SigningAlg::MlDsa65.name() {
        return Err(ErrorKind::UnsupportedAlg.into());
    }
    let octets = b64url_decode(octets.ok_or_else(malformed)?).map_err(|_| malformed())?;
    let read = public(&octets)?;
    let Some(seed) = seed else {
        return Ok((read, None));
    };
    let seed = b64url_decode(seed)
        .map(SecretBytes::new)
        .map_err(|_| malformed())?;
    let made = private(&seed)?;
    if expands_to(&made, &octets) {
        Ok((read, Some(made)))
    } else {
        Err(malformed())
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;

    use ident_testkit::vector;
    use ident_testkit::vectors::{Outcome, run};
    use serde::Deserialize;

    use crate::alg::SIGNING;
    use crate::jwk::decode::{SIGN, VERIFY};
    use crate::key::private_info;
    use crate::{AnySigningKey, Error, ErrorKind, Kty, MlDsa65, SecretJwk, SigningAlg};
    use ident_testkit::unhex;

    #[derive(Deserialize)]
    struct KeyGen {
        seed: String,
        pk: String,
    }

    fn jwk(more: &str) -> (String, String, String) {
        let mut found = None;
        let tally = run::<KeyGen>(vector!("acvp/ML-DSA-keyGen-FIPS204.json"), 25, |case| {
            let text = |octets: &str| ident_base::b64url_encode(&unhex(octets));
            found.get_or_insert((text(&case.pk), text(&case.seed)));
            Outcome::Checked
        });
        assert_eq!(tally.checked(), 25);
        let (octets, seed) = found.unwrap_or_default();
        let json =
            format!(r#"{{"kty":"AKP","alg":"ML-DSA-65","pub":"{octets}","priv":"{seed}"{more}}}"#);
        (json, octets, seed)
    }

    fn kind(outcome: Result<(), Error>) -> Option<ErrorKind> {
        outcome.err().map(|e| e.kind())
    }

    #[test]
    fn an_akp_key_takes_only_ml_dsa_65() {
        let key = SecretJwk::decode(jwk("").0.as_bytes()).ok();
        assert_eq!(key.as_ref().map(SecretJwk::kty), Some(Kty::Akp));
        let Some(key) = key else { return };
        let info = private_info(&key.material);
        for alg in SIGNING {
            for op in [SIGN, VERIFY] {
                assert_eq!(
                    kind(key.meta.check_sig(info, alg, op)),
                    (alg != SigningAlg::MlDsa65).then_some(ErrorKind::AlgMismatch),
                    "{alg:?}"
                );
            }
        }
    }

    #[test]
    fn debug_shows_no_key_or_seed() {
        let (json, octets, seed) = jwk(r#","kid":"k""#);
        let key = SecretJwk::decode(json.as_bytes()).ok();
        let public = key.as_ref().and_then(SecretJwk::public);
        let signing = key.as_ref().map(SecretJwk::signing_key::<MlDsa65>);
        let any = key.as_ref().map(AnySigningKey::from_jwk);
        let shown = format!("{key:?} {public:?} {signing:?} {any:?}");
        assert_eq!(
            shown,
            r#"Some(SecretJwk { kty: Akp, kid: Some(Kid("k")), alg: Some("ML-DSA-65") }) Some(Jwk { kty: Akp, kid: Some(Kid("k")), alg: Some("ML-DSA-65") }) Some(Ok(SigningKey { alg: MlDsa65 })) Some(Ok(AnySigningKey { alg: MlDsa65 }))"#
        );
        assert_eq!((octets.len(), seed.len()), (2_603, 43));
        assert!(!shown.contains(&octets) && !shown.contains(&seed));
    }
}
