use crate::common::{case_key, config};
use crate::common_figures;
use crate::common_sections;

use std::collections::BTreeMap;

use ident_jose::{
    Alg, AnySigningKey, AnyUnsigned, AnyVerifyKey, EdDsa, ErrorKind, Es256, Es384, Header, Hs256,
    Hs384, Hs512, Jws, Kid, SecretJwk, Unsigned,
};
use ident_testkit::vector;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

fn figure_key(example: &str) -> String {
    let keys = common_figures::all(vector!("rfc7520/jwk.json"));
    let found = keys
        .examples
        .iter()
        .find(|e| e.example == example)
        .and_then(|e| e.figures.last())
        .and_then(|f| f.json.as_ref())
        .map(|j| j.text().to_owned())
        .unwrap_or_default();
    assert!(!found.is_empty(), "{example}");
    found
}

fn bound(jwk: &str, alg: &str) -> String {
    let mut members: BTreeMap<String, String> = serde_json::from_str(jwk).unwrap_or_default();
    members.remove("use");
    members.remove("key_ops");
    members.insert("alg".to_owned(), alg.to_owned());
    serde_json::to_string(&members).unwrap_or_default()
}

fn header<A: Alg>(kid: &str) -> Header<A> {
    Kid::new(kid).map_or_else(|_| Header::new(), |kid| Header::new().with_kid(kid))
}

fn agree<A: Alg>(
    (lo, hi): (usize, usize),
    payload: &[u8],
    kid: &str,
    fill: u8,
) -> Result<(), TestCaseError> {
    let name = A::ALG.name();
    let make = || Unsigned::<A>::jws(header::<A>(kid), payload);
    let unsigned = make().map_err(|_| TestCaseError::fail("jws"))?;
    let want_input = unsigned.signing_input().to_vec();
    let want_kid = Kid::new(kid).ok();
    let any = AnyUnsigned::from(unsigned);
    prop_assert_eq!(any.alg(), A::ALG, "{}", name);
    prop_assert_eq!(any.kid(), want_kid.as_ref(), "{}", name);
    prop_assert_eq!(any.signing_input(), want_input.as_slice(), "{}", name);
    for len in [lo, lo + (hi - lo) / 2, hi] {
        let bytes = vec![fill; len];
        let typed = make()
            .ok()
            .zip(A::Signature::try_from(bytes.as_slice()).ok())
            .and_then(|(u, s)| u.finish(s).ok())
            .map(|t| t.as_str().to_owned());
        let any = make()
            .map(AnyUnsigned::from)
            .and_then(|u| u.finish(&bytes))
            .map(|t| t.as_str().to_owned())
            .map_err(|e| e.kind());
        prop_assert!(typed.is_some(), "{} {}", name, len);
        prop_assert_eq!(Ok(typed.unwrap_or_default()), any, "{} {}", name, len);
    }
    for len in [0, lo - 1, hi + 1] {
        let refused = make()
            .map(AnyUnsigned::from)
            .and_then(|u| u.finish(&vec![fill; len]))
            .err()
            .map(|e| e.kind());
        prop_assert_eq!(refused, Some(ErrorKind::Malformed), "{} {}", name, len);
    }
    Ok(())
}

#[test]
fn any_finish_agrees() {
    let strategy = (
        proptest::collection::vec(any::<u8>(), 0..80),
        "[a-z0-9]{0,12}",
        any::<u8>(),
    );
    let outcome = TestRunner::new(config(4, 0x5eed_00a1)).run(&strategy, |(payload, kid, fill)| {
        agree::<Hs256>((32, 32), &payload, &kid, fill)?;
        agree::<Hs384>((48, 48), &payload, &kid, fill)?;
        agree::<Hs512>((64, 64), &payload, &kid, fill)?;
        agree::<Es256>((64, 64), &payload, &kid, fill)?;
        agree::<Es384>((96, 96), &payload, &kid, fill)?;
        agree::<EdDsa>((64, 64), &payload, &kid, fill)?;
        #[cfg(feature = "es512")]
        agree::<ident_jose::Es512>((132, 132), &payload, &kid, fill)?;
        agree::<ident_jose::Rs256>((256, 1024), &payload, &kid, fill)?;
        agree::<ident_jose::Rs384>((256, 1024), &payload, &kid, fill)?;
        agree::<ident_jose::Rs512>((256, 1024), &payload, &kid, fill)?;
        agree::<ident_jose::Ps256>((256, 1024), &payload, &kid, fill)?;
        agree::<ident_jose::Ps384>((256, 1024), &payload, &kid, fill)?;
        agree::<ident_jose::Ps512>((256, 1024), &payload, &kid, fill)?;
        #[cfg(feature = "ml-dsa")]
        agree::<ident_jose::MlDsa65>(
            (
                ident_jose::MLDSA65_SIGNATURE_LEN,
                ident_jose::MLDSA65_SIGNATURE_LEN,
            ),
            &payload,
            &kid,
            fill,
        )?;
        Ok(())
    });
    assert_eq!(outcome, Ok(()));
}

fn round<A: Alg>(
    base: &str,
    payload: &[u8],
    seed: u8,
    named: bool,
    at: usize,
) -> Result<(), TestCaseError> {
    let name = A::ALG.name();
    let secret = SecretJwk::decode(bound(base, name).as_bytes())
        .map_err(|_| TestCaseError::fail(format!("decode {name}")))?;
    let key = AnySigningKey::from_jwk(&secret)
        .map_err(|_| TestCaseError::fail(format!("bind {name}")))?;
    prop_assert_eq!(key.alg(), A::ALG);
    let head = match (named, secret.kid()) {
        (true, Some(kid)) => Header::<A>::new().with_kid(kid.clone()),
        _ => Header::new(),
    };
    let mut entropy = ident_testkit::seeded(u64::from(seed));
    let token = Unsigned::<A>::jws(head, payload)
        .map(AnyUnsigned::from)
        .and_then(|u| u.sign(&key, &mut entropy))
        .map_err(|e| TestCaseError::fail(format!("sign {name}: {:?}", e.kind())))?;
    let typed = secret
        .verify_key::<A>()
        .map_err(|_| TestCaseError::fail("verify key"))?;
    let verified = Jws::parse(token.as_str())
        .and_then(|j| j.verify(&typed))
        .map_err(|_| TestCaseError::fail("verify"))?;
    prop_assert_eq!(verified.bytes(), payload, "{}", name);
    if let Some(public) = secret.public() {
        let any =
            AnyVerifyKey::from_jwk(&public).map_err(|_| TestCaseError::fail("any verify key"))?;
        let verified = Jws::parse(token.as_str())
            .and_then(|j| j.verify_any(&any))
            .map_err(|_| TestCaseError::fail("verify_any"))?;
        prop_assert_eq!(verified.bytes(), payload, "{}", name);
    }
    let mut bytes = token.as_str().as_bytes().to_vec();
    let place = at % bytes.len();
    if let Some(byte) = bytes.get_mut(place).filter(|b| **b != b'.') {
        *byte = if *byte == b'A' { b'B' } else { b'A' };
        let changed = String::from_utf8(bytes).map_err(|_| TestCaseError::fail("utf8"))?;
        prop_assert_ne!(
            Jws::parse(&changed)
                .and_then(|j| j.verify(&typed))
                .err()
                .map(|e| e.kind()),
            None,
            "a changed byte is refused, as whichever of the signature, the header or the encoding it hit"
        );
    }
    Ok(())
}

#[test]
fn any_sign_round_trip() {
    let hs = case_key(vector!("rfc7515/jws.json"), "a1-hs256-valid", false);
    let p256 = case_key(vector!("rfc7518/appendix-c.json"), "c-recipient", true);
    let p384 = case_key(
        vector!("jose-derived/thumbprint.json"),
        "ec-p384-private-members-ignored",
        false,
    );
    let okp = common_sections::all(vector!("rfc8037/appendix-a.json"));
    let ed = okp
        .first()
        .and_then(|a| a.section.blocks.first())
        .map(|b| b.joined.clone())
        .unwrap_or_default();
    assert!(!ed.is_empty());
    #[cfg(feature = "es512")]
    let p521 = figure_key("3.2");
    #[cfg(feature = "rsa-sign")]
    let rsa = figure_key("3.4");
    let strategy = (
        proptest::collection::vec(any::<u8>(), 0..120),
        any::<u8>(),
        any::<bool>(),
        any::<usize>(),
    );
    let outcome =
        TestRunner::new(config(4, 0x5eed_00a2)).run(&strategy, |(payload, seed, named, at)| {
            round::<Hs256>(&hs, &payload, seed, named, at)?;
            round::<Hs384>(&hs, &payload, seed, named, at)?;
            round::<Hs512>(&hs, &payload, seed, named, at)?;
            round::<Es256>(&p256, &payload, seed, named, at)?;
            round::<Es384>(&p384, &payload, seed, named, at)?;
            round::<EdDsa>(&ed, &payload, seed, named, at)?;
            #[cfg(feature = "es512")]
            round::<ident_jose::Es512>(&p521, &payload, seed, named, at)?;
            #[cfg(feature = "rsa-sign")]
            {
                round::<ident_jose::Rs256>(&rsa, &payload, seed, named, at)?;
                round::<ident_jose::Rs384>(&rsa, &payload, seed, named, at)?;
                round::<ident_jose::Rs512>(&rsa, &payload, seed, named, at)?;
                round::<ident_jose::Ps256>(&rsa, &payload, seed, named, at)?;
                round::<ident_jose::Ps384>(&rsa, &payload, seed, named, at)?;
                round::<ident_jose::Ps512>(&rsa, &payload, seed, named, at)?;
            }
            Ok(())
        });
    assert_eq!(outcome, Ok(()));
}
