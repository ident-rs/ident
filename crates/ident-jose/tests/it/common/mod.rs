use ident_jose::{
    Alg, EdDsa, Error, Es256, Es384, Hs256, Hs384, Hs512, Jwk, Jws, Ps256, Ps384, Ps512, Rs256,
    Rs384, Rs512, SecretJwk, VerifyKey,
};
use ident_testkit::vectors::{Json, Outcome, Vector, run};
use proptest::test_runner::{Config, RngSeed};
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    id: String,
    jwk: Option<Json>,
    private_jwk: Option<Json>,
}

pub(crate) fn case_key(file: Vector, id: &str, private: bool) -> String {
    let mut found = String::new();
    let tally = run::<Case>(file, 1, |case| {
        let json = if private {
            case.private_jwk.as_ref()
        } else {
            case.jwk.as_ref()
        };
        if found.is_empty() && id == case.id {
            found = json.map(|j| j.text().to_owned()).unwrap_or_default();
        }
        Outcome::Checked
    });
    assert_eq!(tally.checked(), tally.total());
    assert!(!found.is_empty(), "{id}");
    found
}

pub(crate) fn config(cases: u32, seed: u64) -> Config {
    Config {
        cases,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..Config::default()
    }
}

fn go<A: Alg>(key: Result<VerifyKey<A>, Error>, jws: &str) -> Result<(), Error> {
    Jws::parse(jws)?.verify(&key?).map(|_| ())
}

pub(crate) fn verify(alg: &str, jwk: &str, jws: &str) -> Result<(), Error> {
    let (secret, public) = (
        SecretJwk::decode(jwk.as_bytes()),
        Jwk::decode(jwk.as_bytes()),
    );
    match alg {
        "HS256" => go::<Hs256>(secret.and_then(|k| k.verify_key()), jws),
        "HS384" => go::<Hs384>(secret.and_then(|k| k.verify_key()), jws),
        "HS512" => go::<Hs512>(secret.and_then(|k| k.verify_key()), jws),
        "RS256" => go::<Rs256>(public.and_then(|k| k.verify_key()), jws),
        "RS384" => go::<Rs384>(public.and_then(|k| k.verify_key()), jws),
        "RS512" => go::<Rs512>(public.and_then(|k| k.verify_key()), jws),
        "PS256" => go::<Ps256>(public.and_then(|k| k.verify_key()), jws),
        "PS384" => go::<Ps384>(public.and_then(|k| k.verify_key()), jws),
        "PS512" => go::<Ps512>(public.and_then(|k| k.verify_key()), jws),
        "ES256" => go::<Es256>(public.and_then(|k| k.verify_key()), jws),
        #[cfg(feature = "es512")]
        "ES512" => go::<ident_jose::Es512>(public.and_then(|k| k.verify_key()), jws),
        "ES384" => go::<Es384>(public.and_then(|k| k.verify_key()), jws),
        "EdDSA" => go::<EdDsa>(public.and_then(|k| k.verify_key()), jws),
        _ => go::<Hs256>(Err(ident_jose::ErrorKind::UnsupportedAlg.into()), jws),
    }
}
