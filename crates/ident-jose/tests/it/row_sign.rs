use crate::common::{case_key, config};
use crate::common_figures;
use crate::common_sections;

use ident_jose::{
    Compact, EdDsa, Es256, Es384, Header, Hs256, Jws, Kid, LocalAlg, SecretJwk, Signer, SigningKey,
    Unsigned, VerifyKey,
};
use ident_testkit::vector;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

struct Pair<A: LocalAlg> {
    signer: SigningKey<A>,
    verifier: VerifyKey<A>,
}

fn pair<A: LocalAlg>(jwk: &str) -> Option<Pair<A>> {
    let secret = SecretJwk::decode(jwk.as_bytes()).ok()?;
    Some(Pair {
        signer: secret.signing_key().ok()?,
        verifier: secret.verify_key().ok()?,
    })
}

fn round<A: LocalAlg>(
    pair: &Pair<A>,
    payload: &[u8],
    kid: &str,
    at: usize,
) -> Result<(), TestCaseError> {
    let header =
        || Kid::new(kid).map_or_else(|_| Header::<A>::new(), |kid| Header::new().with_kid(kid));
    let signed = Unsigned::<A>::jws(header(), payload).and_then(|u| u.sign(&pair.signer));
    prop_assert_eq!(signed.as_ref().err().map(|e| e.kind()), None);
    let token = signed.map_err(|_| TestCaseError::fail("sign"))?;
    let unsigned = Unsigned::<A>::jws(header(), payload).map_err(|_| TestCaseError::fail("jws"))?;
    let signature = Signer::<A>::sign(&pair.signer, unsigned.signing_input())
        .map_err(|_| TestCaseError::fail("sig"))?;
    let finished = unsigned
        .finish(signature)
        .map_err(|_| TestCaseError::fail("finish"))?;
    prop_assert_eq!(finished.as_str(), token.as_str());
    let parsed = Jws::parse(token.as_str()).map_err(|_| TestCaseError::fail("parse"))?;
    let want = Kid::new(kid).ok();
    prop_assert_eq!(parsed.kids().first(), want.as_ref());
    let verified = parsed
        .verify(&pair.verifier)
        .map_err(|_| TestCaseError::fail("verify"))?;
    prop_assert_eq!(verified.bytes(), payload);
    let mut bytes = token.as_str().as_bytes().to_vec();
    let place = at % bytes.len();
    if let Some(byte) = bytes.get_mut(place).filter(|b| **b != b'.') {
        *byte = if *byte == b'A' { b'B' } else { b'A' };
        let changed = String::from_utf8(bytes).map_err(|_| TestCaseError::fail("utf8"))?;
        prop_assert_ne!(
            Jws::parse(&changed)
                .and_then(|j| j.verify(&pair.verifier))
                .err()
                .map(|e| e.kind()),
            None,
            "a changed byte is refused, as whichever of the signature, the header or the encoding it hit"
        );
    }
    Ok(())
}

#[test]
fn sign_round_trip() {
    let appendix_c = vector!("rfc7518/appendix-c.json");
    let p256 = pair::<Es256>(&case_key(appendix_c, "c-recipient", true));
    let derived = case_key(
        vector!("jose-derived/thumbprint.json"),
        "ec-p384-private-members-ignored",
        false,
    );
    let mut members: std::collections::BTreeMap<String, String> =
        serde_json::from_str(&derived).unwrap_or_default();
    members.remove("use");
    let p384 = pair::<Es384>(&serde_json::to_string(&members).unwrap_or_default());
    let okp = common_sections::all(vector!("rfc8037/appendix-a.json"));
    let ed = pair::<EdDsa>(
        okp.first()
            .and_then(|a| a.section.blocks.first())
            .map(|b| b.joined.as_str())
            .unwrap_or_default(),
    );
    let hs = pair::<Hs256>(&case_key(
        vector!("rfc7515/jws.json"),
        "a1-hs256-valid",
        false,
    ));
    assert!(p256.is_some() && p384.is_some() && ed.is_some() && hs.is_some());
    let strategy = (
        proptest::collection::vec(any::<u8>(), 0..120),
        "[a-zA-Z0-9\"\\\\ /-]{0,24}",
        any::<usize>(),
    );
    let outcome = TestRunner::new(config(8, 0x5eed_0004)).run(&strategy, |(payload, kid, at)| {
        if let Some(p) = &p256 {
            round(p, &payload, &kid, at)?;
        }
        if let Some(p) = &p384 {
            round(p, &payload, &kid, at)?;
        }
        if let Some(p) = &ed {
            round(p, &payload, &kid, at)?;
        }
        if let Some(p) = &hs {
            round(p, &payload, &kid, at)?;
        }
        Ok(())
    });
    assert_eq!(outcome, Ok(()));
}

#[cfg(feature = "es512")]
#[test]
fn sign_round_trip_p521() {
    let keys = common_figures::all(vector!("rfc7520/jwk.json"));
    let private = keys
        .examples
        .iter()
        .find(|e| e.example == "3.2")
        .and_then(|e| e.figures.last())
        .map(|f| f.joined.clone())
        .unwrap_or_default();
    let pair = pair::<ident_jose::Es512>(&private);
    assert!(pair.is_some());
    let strategy = (
        proptest::collection::vec(any::<u8>(), 0..120),
        "[a-z]{0,12}",
        any::<usize>(),
    );
    let outcome = TestRunner::new(config(8, 0x5eed_0005)).run(&strategy, |(payload, kid, at)| {
        if let Some(p) = &pair {
            round(p, &payload, &kid, at)?;
        }
        Ok(())
    });
    assert_eq!(outcome, Ok(()));
}

#[test]
fn serializations_agree() {
    let hs = pair::<Hs256>(&case_key(
        vector!("rfc7515/jws.json"),
        "a1-hs256-valid",
        false,
    ));
    assert!(hs.is_some());
    let strategy = proptest::collection::vec(any::<u8>(), 0..120);
    let outcome = TestRunner::new(config(8, 0x5eed_0007)).run(&strategy, |payload| {
        let Some(p) = &hs else {
            return Err(TestCaseError::fail("pair"));
        };
        let sign = |payload: &[u8]| {
            Unsigned::<Hs256>::jws(Header::new(), payload)
                .and_then(|u| u.sign(&p.signer))
                .map_err(|_| TestCaseError::fail("sign"))
        };
        let token = sign(&payload)?;
        let read = |json: &str| {
            Jws::parse_json(json.as_bytes())
                .and_then(|j| j.verify(&p.verifier))
                .map(|v| v.bytes().to_vec())
        };
        prop_assert_eq!(read(&token.flattened()).ok(), Some(payload.clone()));
        let general = Compact::general(&[sign(&payload)?, sign(&payload)?]);
        prop_assert_eq!(
            general.ok().and_then(|json| read(&json).ok()),
            Some(payload.clone())
        );
        Ok(())
    });
    assert_eq!(outcome, Ok(()));
}
