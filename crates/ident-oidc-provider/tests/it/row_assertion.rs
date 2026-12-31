use crate::assertion_rig;
use crate::common;
use crate::token_rig;

use assertion_rig::{
    ABSENT, ALGS, MACHINE, Members, TYPE, assertion, claims, fixture, header, interop, part,
    present, presenting, public, public_half, raw, set, signed, spent, spent_key,
};
use common::Result;
use common::rig::{CLIENT, ISSUER, NOW};
use http::Request;
use ident_base::{Effect, b64url_encode};
use ident_jose::Jwk;
use ident_oidc_provider::{
    ClientKeys, ErrorKind, Key, MAX_ASSERTION_SECS, MAX_ASSERTION_SKEW_SECS, MAX_CLIENT_KEYS,
    MAX_JTI, Step,
};
use token_rig::{
    Fixture, Shape, basic, bearer, commit_on, digest_of, error_of, guards, request, shape,
};

fn authenticated() -> (u16, String) {
    (400, r#"{"error":"unauthorized_client"}"#.to_owned())
}

fn denied(f: &mut Fixture) -> Result<Shape> {
    let wrong = request(
        Some(&basic(CLIENT, "wrong")),
        &[("grant_type", "refresh_token"), ("refresh_token", "none")],
    )?;
    let answer = shape(&f.exchange(&wrong, NOW)?);
    assert_eq!(answer.0, 401);
    assert_eq!(answer.2, br#"{"error":"invalid_client"}"#);
    Ok(answer)
}

fn assert_denied(f: &mut Fixture, request: &Request<Vec<u8>>, why: &str) -> Result {
    let want = denied(f)?;
    let before = f.rows(NOW);
    let answer = f.exchange(request, NOW)?;
    assert_eq!(shape(&answer), want, "{why}");
    assert_eq!(f.rows(NOW), before, "{why}");
    Ok(())
}

fn check(f: &mut Fixture, jti: &str, name: &str, to: &str, good: bool) -> Result {
    let text = assertion(jti, &[(name, to.to_owned())])?;
    if good {
        assert_eq!(
            error_of(&present(f, &text, NOW)?),
            authenticated(),
            "{name} {to}"
        );
        Ok(())
    } else {
        assert_denied(f, &presenting(&text, &[])?, &format!("{name} {to}"))
    }
}

fn kind(keys: Vec<Jwk>) -> Option<ErrorKind> {
    ClientKeys::new(keys).err().map(|e| e.kind())
}

#[test]
fn a_machine_client_registers_one_to_four_public_keys() -> Result {
    let all = ALGS
        .iter()
        .map(|alg| public(alg, &[]))
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(
        ClientKeys::new(all)?.kids().collect::<Vec<_>>(),
        ALGS,
        "the kids in the order given"
    );
    for alg in ALGS {
        let used = public(alg, &[("use", raw("sig"))])?;
        assert_eq!(
            ClientKeys::new(vec![used])?,
            ClientKeys::new(vec![public(alg, &[])?])?,
            "{alg}"
        );
        assert_eq!(
            kind(vec![public(alg, &[("kid", ABSENT)])?]),
            Some(ErrorKind::Missing)
        );
        assert_eq!(
            kind(vec![public(alg, &[("use", raw("enc"))])?]),
            Some(ErrorKind::Malformed)
        );
    }
    assert_eq!(kind(Vec::new()), Some(ErrorKind::Missing));
    let ml = |i: usize| -> Result<Jwk> {
        let first = u8::try_from(i)?;
        let bytes = b64url_encode(&[first; 1_952]);
        public(
            "ML-DSA-65",
            &[("kid", raw(format!("k{i}"))), ("pub", raw(bytes))],
        )
    };
    let many = |n: usize| (0..n).map(ml).collect::<Result<Vec<_>>>();
    assert_eq!(kind(many(MAX_CLIENT_KEYS)?), None);
    assert_eq!(kind(many(MAX_CLIENT_KEYS + 1)?), Some(ErrorKind::TooLarge));
    Ok(())
}

#[test]
fn a_key_given_twice_and_a_key_of_another_algorithm_are_refused() -> Result {
    let ed = || public("EdDSA", &[]);
    assert_eq!(kind(vec![ed()?, ed()?]), Some(ErrorKind::Duplicate));
    assert_eq!(
        kind(vec![ed()?, public("EdDSA", &[("kid", raw("other"))])?]),
        Some(ErrorKind::Duplicate),
        "one key under two kids"
    );
    assert_eq!(
        kind(vec![ed()?, public("ES256", &[("kid", raw("EdDSA"))])?]),
        Some(ErrorKind::Duplicate),
        "two keys under one kid"
    );
    let other = |name: &str| public_half(interop(name)?);
    let mut p384 = interop("ES384")?;
    set(&mut p384, "alg", raw("ES256"));
    for jwk in [
        other("RS256")?,
        other("PS256")?,
        other("ES384")?,
        public("ES256", &[("alg", ABSENT)])?,
        public("ES256", &[("alg", raw("ECDH-ES"))])?,
        public("EdDSA", &[("alg", ABSENT)])?,
        public("ES256", &[("alg", raw("EdDSA"))])?,
        public("EdDSA", &[("alg", raw("ES256"))])?,
        public_half(p384)?,
    ] {
        let named = serde_json::to_string(&jwk)?;
        assert_eq!(kind(vec![jwk]), Some(ErrorKind::Malformed), "{named}");
    }
    Ok(())
}

#[test]
fn an_assertion_of_each_algorithm_authenticates_and_is_spent() -> Result {
    let mut f = fixture()?;
    for alg in ALGS {
        let text = signed(alg, &header(alg), &claims(alg))?;
        let answer = present(&mut f, &text, NOW)?;
        assert_eq!(error_of(&answer), authenticated(), "{alg}");
        let mut row = vec![1, 10];
        row.extend((NOW.secs() + MAX_ASSERTION_SECS + MAX_ASSERTION_SKEW_SECS).to_be_bytes());
        assert!(
            spent(&f, NOW).contains(&(spent_key(MACHINE, alg), row)),
            "{alg}: the row of the jti goes at exp plus the skew"
        );
    }
    assert_eq!(spent(&f, NOW).len(), ALGS.len());
    Ok(())
}

#[test]
fn the_effect_that_answers_expects_the_client_and_no_spent_row() -> Result {
    let mut f = fixture()?;
    let sent = presenting(&assertion("j-1", &[])?, &[])?;
    let Step::Load(load) = f.rig.provider.token(&sent, NOW) else {
        return Err("not a load".into());
    };
    let client = Key::Client(digest_of(MACHINE));
    let key = spent_key(MACHINE, "j-1");
    assert_eq!(load.keys(), [client, key], "the keys come from the store");
    let rig = &mut f.rig;
    let commit = commit_on(&rig.provider, &mut rig.store, &sent, NOW, &mut rig.entropy)?;
    assert_eq!(guards(&commit), [(client, "unchanged"), (key, "absent")]);
    Ok(())
}

#[test]
fn an_assertion_is_good_once_for_its_client() -> Result {
    let mut f = fixture()?;
    let text = assertion("j-1", &[])?;
    assert_eq!(error_of(&present(&mut f, &text, NOW)?), authenticated());
    let want = denied(&mut f)?;
    let last = NOW.saturating_add(MAX_ASSERTION_SECS + MAX_ASSERTION_SKEW_SECS - 1);
    let after = last.saturating_add(1);
    assert_eq!(spent(&f, last).len(), 1, "kept while it would be accepted");
    for now in [NOW, last, after] {
        assert_eq!(shape(&present(&mut f, &text, now)?), want, "{now:?}");
    }
    let again = assertion("j-1", &[("exp", raw(NOW.secs() + 59))])?;
    assert_denied(&mut f, &presenting(&again, &[])?, "the jti in another JWT")?;
    let other = assertion("j-1", &[("iss", raw("other")), ("sub", raw("other"))])?;
    assert_eq!(
        error_of(&present(&mut f, &other, NOW)?),
        authenticated(),
        "another client's jti is its own"
    );
    Ok(())
}

#[test]
fn a_corrupt_row_of_an_assertion_is_a_server_error() -> Result {
    let mut f = fixture()?;
    let client = f.rows(NOW).remove(&Key::Client(digest_of(MACHINE)));
    let effect = Effect::builder(&mut f.rig.entropy)
        .create(
            spent_key(MACHINE, "j-1"),
            client.ok_or("the machine client is registered")?,
            None,
        )
        .build()
        .map_err(|e| format!("{e:?}"))?;
    f.rig.apply(&effect)?;
    let answer = present(&mut f, &assertion("j-1", &[])?, NOW)?;
    assert_eq!(
        error_of(&answer),
        (500, r#"{"error":"server_error"}"#.to_owned())
    );
    Ok(())
}

#[test]
fn an_unspent_assertion_is_accepted_to_its_last_second() -> Result {
    let last = NOW.saturating_add(MAX_ASSERTION_SECS + MAX_ASSERTION_SKEW_SECS - 1);
    let mut f = fixture()?;
    let text = assertion("j-1", &[])?;
    assert_eq!(error_of(&present(&mut f, &text, last)?), authenticated());
    Ok(())
}

#[test]
fn the_type_is_absent_generic_or_a_client_assertions() -> Result {
    let mut f = fixture()?;
    let typed = |typ: String, jti: &str| -> Result<String> {
        let mut head = header("ES256");
        set(&mut head, "typ", typ);
        signed("ES256", &head, &claims(jti))
    };
    for (jti, typ) in [
        ("t-1", ABSENT),
        ("t-2", raw("JWT")),
        ("t-3", raw("client-authentication+jwt")),
    ] {
        let text = typed(typ, jti)?;
        assert_eq!(error_of(&present(&mut f, &text, NOW)?), authenticated());
    }
    for typ in ["at+jwt", "dpop+jwt", "logout+jwt", ""] {
        let text = typed(raw(typ), "t-4")?;
        assert_denied(&mut f, &presenting(&text, &[])?, typ)?;
    }
    Ok(())
}

#[test]
fn the_audience_is_the_issuer_alone() -> Result {
    let mut f = fixture()?;
    let token = format!("{ISSUER}/token");
    for (jti, aud) in [("a-1", raw(ISSUER)), ("a-2", raw([ISSUER]))] {
        check(&mut f, jti, "aud", &aud, true)?;
    }
    for aud in [
        ABSENT,
        raw(&token),
        raw([&token]),
        raw(format!("{ISSUER}/par")),
        raw(format!("{ISSUER}/")),
        raw("https://OP.example"),
        raw([ISSUER, &token]),
        raw([&token, ISSUER]),
        raw([ISSUER, ISSUER]),
        raw([""; 0]),
        raw([[ISSUER]]),
        format!(r#"{{"aud":"{ISSUER}"}}"#),
    ] {
        check(&mut f, "a-3", "aud", &aud, false)?;
    }
    Ok(())
}

#[test]
fn the_issuer_and_the_subject_are_the_client() -> Result {
    let mut f = fixture()?;
    for name in ["iss", "sub"] {
        for to in [ABSENT, raw("other"), raw(""), raw(7)] {
            check(&mut f, "s-1", name, &to, false)?;
        }
    }
    check(&mut f, "s-1", "iss", &raw(MACHINE), true)
}

#[test]
fn the_times_hold_within_the_skew() -> Result {
    let mut f = fixture()?;
    let now = NOW.secs();
    for (jti, exp) in [
        ("e-1", raw(now - 29)),
        ("e-2", raw(now + 60)),
        ("e-3", raw(f64::from(u32::try_from(now)?) + 59.5)),
    ] {
        check(&mut f, jti, "exp", &exp, true)?;
    }
    let half = spent_key(MACHINE, "e-3");
    let (_, row) = spent(&f, NOW)
        .into_iter()
        .find(|(key, _)| *key == half)
        .ok_or("the jti is spent")?;
    assert_eq!(
        row.get(2..),
        Some(&(now + 90).to_be_bytes()[..]),
        "a fraction is kept to the second after it"
    );
    for exp in [
        ABSENT,
        raw(now - 30),
        raw(now + 61),
        raw(f64::from(u32::try_from(now)?) + 60.5),
        raw(u64::MAX),
        raw(1e300),
        raw(-1),
        raw((now + 60).to_string()),
    ] {
        check(&mut f, "e-4", "exp", &exp, false)?;
    }
    for name in ["nbf", "iat"] {
        check(&mut f, name, name, &raw(now + 30), true)?;
        check(&mut f, "e-4", name, &raw(now + 31), false)?;
        check(&mut f, "e-4", name, &raw("now"), false)?;
    }
    Ok(())
}

#[test]
fn the_jti_is_one_to_128_visible_characters() -> Result {
    let mut f = fixture()?;
    for jti in ["~".to_owned(), "!".to_owned(), "a".repeat(MAX_JTI)] {
        check(&mut f, "j", "jti", &raw(&jti), true)?;
        assert!(
            spent(&f, NOW)
                .iter()
                .any(|(key, _)| *key == spent_key(MACHINE, &jti))
        );
    }
    for jti in [
        ABSENT,
        raw(""),
        raw("a".repeat(MAX_JTI + 1)),
        raw("a b"),
        raw("a\u{7f}"),
        raw("\u{e9}"),
        raw(1),
    ] {
        check(&mut f, "j", "jti", &jti, false)?;
    }
    Ok(())
}

#[test]
fn the_signature_verifies_under_the_registered_key_the_header_names() -> Result {
    let mut f = fixture()?;
    let mut refuse =
        |text: &str, why: &str| -> Result { assert_denied(&mut f, &presenting(text, &[])?, why) };
    let with = |name: &str, to: String| -> Result<Members> {
        let mut head = header("ES256");
        set(&mut head, name, to);
        Ok(head)
    };
    for (head, why) in [
        (with("kid", ABSENT)?, "no kid"),
        (with("kid", raw("unknown"))?, "an unknown kid"),
        (with("kid", raw("EdDSA"))?, "the kid of another key"),
        (with("alg", raw("EdDSA"))?, "another alg for the kid"),
        (with("alg", raw("HS256"))?, "a MAC"),
        (with("alg", raw("none"))?, "no signature"),
        (with("crit", raw(["x"]))?, "a critical header"),
    ] {
        refuse(&signed("ES256", &head, &claims("k-1"))?, why)?;
    }
    let mut own = with("kid", raw("unknown"))?;
    set(&mut own, "jwk", raw(public("ES256", &[])?));
    set(&mut own, "jku", raw("https://client.example/jwks"));
    refuse(&signed("ES256", &own, &claims("k-1"))?, "a key it brings")?;

    let good = assertion("k-1", &[])?;
    let (input, signature) = good.rsplit_once('.').ok_or("three parts")?;
    let (head, _) = input.split_once('.').ok_or("three parts")?;
    let other = part(&claims("k-2"));
    refuse(&format!("{head}.{other}.{signature}"), "another payload")?;
    refuse(&format!("{input}."), "an empty signature")?;
    refuse(input, "two parts")?;
    refuse(&format!("{good}.x"), "four parts")?;
    refuse(&format!("{good} {good}"), "two JWTs")?;
    refuse("x", "no JWS")?;
    refuse("", "an empty assertion")?;
    assert_eq!(error_of(&present(&mut f, &good, NOW)?), authenticated());
    Ok(())
}

#[test]
fn a_client_authenticates_by_its_own_method_alone() -> Result {
    let mut f = fixture()?;
    let text = assertion("m-1", &[])?;
    let grant = [("grant_type", "refresh_token"), ("refresh_token", "none")];
    let with = |auth: Option<&str>, more: &[(&str, &str)]| {
        let mut params = grant.to_vec();
        params.extend_from_slice(more);
        request(auth, &params)
    };
    let (sent, typed) = (
        ("client_assertion", text.as_str()),
        ("client_assertion_type", TYPE),
    );
    let id = ("client_id", MACHINE);
    f.public_refreshing("spa")?;
    let public = ("client_id", "spa");
    let header = basic(MACHINE, "secret");
    let own = basic(CLIENT, &f.secret);
    let as_client = |name: &str| assertion("m-2", &[("iss", raw(name)), ("sub", raw(name))]);
    let (secret_client, unknown) = (as_client(CLIENT)?, as_client("nobody")?);
    assert_eq!(
        error_of(&f.exchange(&with(None, &[public])?, NOW)?),
        (400, r#"{"error":"invalid_grant"}"#.to_owned()),
        "a public client that sends neither is known by its client_id"
    );
    for (request, why) in [
        (with(None, &[id])?, "neither"),
        (with(None, &[id, ("client_secret", "secret")])?, "a secret"),
        (with(Some(&header), &[])?, "a Basic header"),
        (
            with(Some(&header), &[sent, typed])?,
            "its assertion beside a Basic header",
        ),
        (
            with(Some(&own), &[sent, typed])?,
            "an assertion beside another client's header",
        ),
        (
            with(None, &[sent, typed, ("client_secret", "s")])?,
            "an assertion beside a secret",
        ),
        (with(None, &[sent])?, "no type"),
        (with(None, &[typed])?, "no assertion"),
        (
            with(None, &[typed, id])?,
            "no assertion, with the client named",
        ),
        (
            with(None, &[public, typed])?,
            "a public client with a type alone",
        ),
        (
            with(None, &[public, sent])?,
            "a public client with an assertion alone",
        ),
        (with(Some(&own), &[typed])?, "a secret beside a type alone"),
        (
            with(
                None,
                &[
                    sent,
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:saml2-bearer",
                    ),
                ],
            )?,
            "another type",
        ),
        (
            presenting(&text, &[("client_id", "other")])?,
            "another client_id",
        ),
        (presenting(&secret_client, &[])?, "a confidential client"),
        (
            presenting(&unknown, &[])?,
            "a client that is not registered",
        ),
    ] {
        assert_denied(&mut f, &request, why)?;
    }
    for repeated in [sent, typed] {
        let answer = f.exchange(&presenting(&text, &[repeated])?, NOW)?;
        assert_eq!(
            error_of(&answer),
            (400, r#"{"error":"invalid_request"}"#.to_owned())
        );
    }
    let named = f.exchange(&presenting(&text, &[id])?, NOW)?;
    assert_eq!(error_of(&named), authenticated(), "with its client_id");
    Ok(())
}

#[test]
fn an_access_token_is_no_assertion_and_an_assertion_no_access_token() -> Result {
    let mut f = fixture()?;
    let mut head = header("ES256");
    set(&mut head, "typ", raw("at+jwt"));
    let mut token = claims("x-1");
    set(&mut token, "client_id", raw(MACHINE));
    set(&mut token, "scope", raw("read"));
    let token = signed("ES256", &head, &token)?;
    assert_denied(&mut f, &presenting(&token, &[])?, "an access token's typ")?;

    let text = assertion("x-2", &[])?;
    let step = f.rig.provider.userinfo(&bearer(&text)?, NOW);
    let answer = common::rig::response(f.rig.run(step, NOW)?)?;
    assert_eq!(answer.status(), 401);
    let challenge = answer
        .headers()
        .get("www-authenticate")
        .ok_or("no challenge")?;
    assert!(challenge.to_str()?.contains(r#"error="invalid_token""#));
    assert_eq!(error_of(&present(&mut f, &text, NOW)?), authenticated());
    Ok(())
}

#[test]
fn an_authenticated_machine_client_holds_neither_grant() -> Result {
    let mut f = fixture()?;
    for (jti, more) in [
        (
            "g-1",
            [
                ("grant_type", "refresh_token"),
                ("refresh_token", "x"),
                ("x", ""),
            ],
        ),
        (
            "g-2",
            [
                ("grant_type", "authorization_code"),
                ("code", "x"),
                ("redirect_uri", "x"),
            ],
        ),
    ] {
        let text = assertion(jti, &[])?;
        let mut params = more.to_vec();
        params.extend([("client_assertion_type", TYPE), ("client_assertion", &text)]);
        let answer = f.exchange(&request(None, &params)?, NOW)?;
        assert_eq!(error_of(&answer), authenticated(), "{jti}");
        assert!(
            spent(&f, NOW)
                .iter()
                .any(|(key, _)| *key == spent_key(MACHINE, jti))
        );
    }
    Ok(())
}
