use ident_jose::{
    Alg, AnyVerifyKey, Error, ErrorKind, Hs256, Hs384, Hs512, Jwk, JwkEntry, JwkSet, Jws, Kty,
    SecretJwk, SigningAlg,
};
use ident_testkit::vector;
use ident_testkit::vectors::{Expected, Outcome, Vector, wycheproof};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Got {
    Verified,
    NoKey,
    Refused(ErrorKind),
}

use Got::{NoKey, Refused, Verified};

fn hmac<A: Alg>(key: &SecretJwk, token: &str) -> Result<Got, Error> {
    let key = key.verify_key::<A>()?;
    Jws::parse(token)?.verify(&key).map(|_| Verified)
}

fn secret(key: &SecretJwk, token: &str) -> Result<Got, Error> {
    let other = |e: &Error| e.kind() == ErrorKind::AlgMismatch;
    match hmac::<Hs256>(key, token) {
        Err(e) if other(&e) => match hmac::<Hs384>(key, token) {
            Err(e) if other(&e) => hmac::<Hs512>(key, token),
            got => got,
        },
        got => got,
    }
}

fn public(key: &Jwk, token: &str) -> Result<Got, Error> {
    let of_type = match key.kty() {
        Kty::Ec => SigningAlg::Es256,
        _ => SigningAlg::Rs256,
    };
    let key = AnyVerifyKey::from_jwk_for(key, key.sig_alg().unwrap_or(of_type))?;
    Jws::parse(token)?.verify_any(&key).map(|_| Verified)
}

fn from_set(set: &str, token: &str) -> Result<Got, Error> {
    let set = JwkSet::decode(set.as_bytes())?;
    let jws = Jws::parse(token)?;
    match jws.kids().first().and_then(|kid| set.find(kid)) {
        Some(JwkEntry::Public(key)) => public(key, token),
        Some(JwkEntry::Secret(key)) => secret(key, token),
        _ => Ok(NoKey),
    }
}

fn from_key(jwk: &str, token: &str) -> Result<Got, Error> {
    match SecretJwk::decode(jwk.as_bytes()) {
        Ok(key) => secret(&key, token),
        Err(_) => public(&Jwk::decode(jwk.as_bytes())?, token),
    }
}

fn row(file: Vector, total: usize, usual: Got, others: &[(Got, &[u32])]) {
    let tally = wycheproof(file, total, |group, case| {
        let key = group.public.as_ref().or(group.private.as_ref());
        let key = key.map(|jwk| jwk.text()).unwrap_or_default();
        let token = case.jws.as_deref().unwrap_or_default();
        let got = if key.contains(r#""keys""#) {
            from_set(key, token)
        } else {
            from_key(key, token)
        };
        let listed = others.iter().find(|(_, ids)| ids.contains(&case.tc_id));
        let expected = match case.result {
            _ if listed.is_some() => listed.map_or(usual, |(got, _)| *got),
            Expected::Valid => Verified,
            _ => usual,
        };
        assert_eq!(
            got.unwrap_or_else(|e| Refused(e.kind())),
            expected,
            "{}: {}",
            case.tc_id,
            case.comment
        );
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (total, total));
}

#[test]
fn json_web_signature() {
    let others: [(Got, &[u32]); 5] = [
        (
            Refused(ErrorKind::Malformed),
            &[
                4, 7, 9, 10, 11, 12, 13, 14, 15, 17, 21, 24, 26, 27, 28, 29, 30, 36, 39, 41, 42,
                43, 44, 45, 360, 361, 362, 363, 364, 365, 366, 368, 369, 371, 374, 375,
                // a `?` in a segment (RFC 7515 2)
                372, 373,
            ],
        ),
        (
            Refused(ErrorKind::AlgMismatch),
            &[
                16, 31, 332, 334, 336, 338, 340, 341, 342, 343, 344,
                // the key's `alg` is PS256, the token's PS384 (RFC 7517 4.4)
                346, 350,
            ],
        ),
        // `alg` is `ES521`, which RFC 7518 3.1 does not have
        (Refused(ErrorKind::UnsupportedAlg), &[347, 351]),
        (Refused(ErrorKind::KeyUse), &[353, 354, 355, 356]),
        // the file holds the token of the valid case 357
        (Verified, &[367, 370]),
    ];
    row(
        vector!("wycheproof/json_web_signature_test.json"),
        401,
        Refused(ErrorKind::BadSignature),
        &others,
    );
}

#[test]
fn json_web_key() {
    let others: [(Got, &[u32]); 5] = [
        (Refused(ErrorKind::BadSignature), &[3]),
        (Refused(ErrorKind::KeyUse), &[21]),
        (Refused(ErrorKind::WeakKey), &[10, 11, 12]),
        (Refused(ErrorKind::AlgMismatch), &[25, 26]),
        // 1: an `oct` key in a set of our own. 4: the second key of one `kid` is malformed.
        // 7: a modulus with the ROCA weakness.
        (Verified, &[1, 4, 7]),
    ];
    row(
        vector!("wycheproof/json_web_key_test.json"),
        26,
        NoKey,
        &others,
    );
}
