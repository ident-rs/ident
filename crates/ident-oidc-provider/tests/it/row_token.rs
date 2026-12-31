use crate::common;
use crate::token_rig;

use common::Result;
use common::rig::{CB, CLIENT, NOW, query};
use http::Method;
use ident_base::UnixTime;
use ident_oidc_provider::{Key, Record};
use token_rig::{
    Fixture, NONCE, OPEN, PUBLIC, access_bytes, basic, error_of, headers, pairs, refused, request,
    secret_digest, spent_bytes, tokens, verifier,
};

const NO_CACHE: [(&str, &str); 3] = [
    ("cache-control", "no-store"),
    ("content-type", "application/json"),
    ("pragma", "no-cache"),
];

fn form<'a>(code: &'a str, verifier: &'a str) -> Vec<(&'static str, &'a str)> {
    vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", CB),
        ("code_verifier", verifier),
    ]
}

fn with<'a>(
    mut base: Vec<(&'a str, &'a str)>,
    set: &[(&'a str, &'a str)],
    drop: &[&str],
) -> Vec<(&'a str, &'a str)> {
    base.retain(|(n, _)| !drop.contains(n) && !set.iter().any(|(s, _)| s == n));
    base.extend_from_slice(set);
    base
}

fn answer(f: &mut Fixture, auth: Option<&str>, params: &[(&str, &str)]) -> Result<(u16, String)> {
    let r = f.exchange(&request(auth, params)?, NOW)?;
    let mut want = pairs(&NO_CACHE);
    if r.status() == 401 {
        want.push((
            "www-authenticate".to_owned(),
            r#"Basic realm="token", charset="UTF-8""#.to_owned(),
        ));
        want.sort();
    }
    assert_eq!(headers(&r), want, "{params:?}");
    Ok(error_of(&r))
}

type Params<'a> = Vec<(&'a str, &'a str)>;

type Named<'a> = (&'a str, Option<&'a str>, Params<'a>);

#[test]
fn a_good_exchange_answers_the_token_response_exactly() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[("nonce", NONCE)])?;
    let r = f.redeem(&code, NOW)?;
    assert_eq!(headers(&r), pairs(&NO_CACHE));
    let t = tokens(&r)?;
    assert_eq!(
        String::from_utf8(r.body().clone())?,
        format!(
            r#"{{"access_token":"{}","token_type":"Bearer","expires_in":3600,"scope":"openid","id_token":"{}"}}"#,
            t.access_token, t.id_token
        )
    );
    common::assert_members(
        &String::from_utf8(r.body().clone())?,
        &[
            "access_token",
            "token_type",
            "expires_in",
            "scope",
            "id_token",
        ],
    )?;
    assert_eq!(
        (t.token_type.as_str(), t.expires_in, t.scope.as_str()),
        ("Bearer", 3_600, "openid")
    );
    assert_eq!(
        t.access_token,
        "3uxZHGYFsWLEda-qbjZtaQYLe7QNApT9MdK6mJZPQww"
    );
    assert!(t.id_token.starts_with("eyJhbGciOiJSUzI1NiIs"));
    Ok(())
}

#[test]
fn the_scope_is_what_was_granted_in_the_codes_order() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[("scope", "profile openid email")])?;
    let t = tokens(&f.redeem(&code, NOW)?)?;
    assert_eq!(t.scope, "email openid profile");
    Ok(())
}

#[test]
fn the_exchange_spends_the_code_and_stores_the_access_token_by_its_digest() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let before = f.rows(NOW);
    let t = tokens(&f.redeem(&code, NOW)?)?;
    let rows = f.rows(NOW);
    let access = secret_digest(&t.access_token);
    let at = NOW.secs() + 3_600;
    assert_eq!(
        rows.get(&Key::Access(access)).map(Record::encode),
        Some(access_bytes(CLIENT, "alice", &["openid"], at))
    );
    assert_eq!(
        rows.get(&Key::Code(secret_digest(&code)))
            .map(Record::encode),
        Some(spent_bytes(CLIENT, &access, at))
    );
    assert_eq!(rows.len(), before.len() + 1, "one access row more");
    Ok(())
}

#[test]
fn the_code_is_read_and_spent_by_its_digest_and_the_row_lapses_with_the_access_token() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    tokens(&f.redeem(&code, NOW)?)?;
    let spent = Key::Code(secret_digest(&code));
    assert!(
        f.rows(UnixTime::new(NOW.secs() + 3_599))
            .contains_key(&spent)
    );
    assert!(
        !f.rows(UnixTime::new(NOW.secs() + 3_600))
            .contains_key(&spent)
    );
    Ok(())
}

#[test]
fn a_request_that_is_not_a_form_post_with_one_of_each_parameter_is_invalid_request() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let v = verifier();
    let auth = basic(CLIENT, &f.secret);
    let good = form(&code, &v);
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("no grant_type", with(good.clone(), &[], &["grant_type"])),
        ("no code", with(good.clone(), &[], &["code"])),
        (
            "no redirect_uri",
            with(good.clone(), &[], &["redirect_uri"]),
        ),
        ("empty code", with(good.clone(), &[("code", "")], &[])),
        (
            "empty grant_type",
            with(good.clone(), &[("grant_type", "")], &[]),
        ),
    ];
    for (name, params) in cases {
        assert_eq!(
            answer(&mut f, Some(&auth), &params)?,
            refused(400, "invalid_request"),
            "{name}"
        );
    }
    for name in ["grant_type", "code", "redirect_uri", "code_verifier"] {
        let mut twice = good.clone();
        twice.extend(good.iter().filter(|(n, _)| *n == name).copied());
        assert_eq!(
            answer(&mut f, Some(&auth), &twice)?,
            refused(400, "invalid_request"),
            "{name} twice"
        );
    }
    let t = tokens(&f.redeem(&code, NOW)?)?;
    assert_eq!(t.token_type, "Bearer", "none of them spent the code");
    Ok(())
}

#[test]
fn a_wrong_content_type_and_a_malformed_body_are_invalid_request() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let v = verifier();
    let auth = basic(CLIENT, &f.secret);
    let good = request(Some(&auth), &form(&code, &v))?;
    let want = refused(400, "invalid_request");
    for (name, request) in [
        ("a wrong type", retyped(&good, Some("application/json"))?),
        ("no type", retyped(&good, None)?),
        ("a bad escape", rebodied(&good, b"grant_type=%zz")?),
        ("a body of 17 KiB", rebodied(&good, &vec![b'a'; 17_000])?),
    ] {
        let r = f.exchange(&request, NOW)?;
        assert_eq!(error_of(&r), want, "{name}");
        assert_eq!(headers(&r), pairs(&NO_CACHE), "{name}");
    }
    let r = f.exchange(
        &retyped(
            &good,
            Some("Application/X-WWW-Form-Urlencoded; charset=UTF-8"),
        )?,
        NOW,
    )?;
    assert_eq!(
        r.status(),
        200,
        "the media type is compared without case and parameters"
    );
    Ok(())
}

#[test]
fn another_method_is_405_with_allow_post_and_spends_nothing() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let v = verifier();
    let auth = basic(CLIENT, &f.secret);
    let good = request(Some(&auth), &form(&code, &v))?;
    let before = f.rows(NOW);
    let mut want = pairs(&NO_CACHE);
    want.push(("allow".to_owned(), "POST".to_owned()));
    want.sort();
    for method in [
        Method::GET,
        Method::HEAD,
        Method::PUT,
        Method::PATCH,
        Method::DELETE,
        Method::OPTIONS,
    ] {
        let (mut parts, body) = good.clone().into_parts();
        parts.method = method.clone();
        let r = f.exchange(&http::Request::from_parts(parts, body), NOW)?;
        let body = if method == Method::HEAD {
            ""
        } else {
            r#"{"error":"invalid_request"}"#
        };
        assert_eq!(error_of(&r), (405, body.to_owned()), "{method}");
        assert_eq!(headers(&r), want, "{method}");
    }
    assert_eq!(f.rows(NOW), before);
    assert_eq!(f.redeem(&code, NOW)?.status(), 200, "the code is unspent");
    Ok(())
}

fn retyped(r: &http::Request<Vec<u8>>, media: Option<&str>) -> Result<http::Request<Vec<u8>>> {
    let (mut parts, body) = r.clone().into_parts();
    parts.headers.remove(http::header::CONTENT_TYPE);
    if let Some(media) = media {
        parts
            .headers
            .insert(http::header::CONTENT_TYPE, media.parse()?);
    }
    Ok(http::Request::from_parts(parts, body))
}

fn rebodied(r: &http::Request<Vec<u8>>, body: &[u8]) -> Result<http::Request<Vec<u8>>> {
    let (parts, _) = r.clone().into_parts();
    Ok(http::Request::from_parts(parts, body.to_vec()))
}

#[test]
fn every_other_grant_type_is_unsupported() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let v = verifier();
    let auth = basic(CLIENT, &f.secret);
    for grant in ["password", "Authorization_Code", " authorization_code"] {
        let params = with(form(&code, &v), &[("grant_type", grant)], &[]);
        assert_eq!(
            answer(&mut f, Some(&auth), &params)?,
            refused(400, "unsupported_grant_type"),
            "{grant}"
        );
    }
    Ok(())
}

#[test]
fn a_client_that_does_not_authenticate_is_invalid_client_with_the_challenge() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let v = verifier();
    let good = form(&code, &v);
    let secret = f.secret.clone();
    let wrong = basic(CLIENT, "not-the-secret");
    let empty = basic(CLIENT, "");
    let unknown = basic("nobody", &secret);
    let public = basic(PUBLIC, &secret);
    let other = basic(OPEN, &secret);
    let auth = basic(CLIENT, &secret);
    let with_id = with(good.clone(), &[("client_id", CLIENT)], &[]);
    let with_secret = with(good.clone(), &[("client_secret", &secret)], &[]);
    let cases: [Named; 8] = [
        ("no credentials", None, good.clone()),
        ("a wrong secret", Some(&wrong), good.clone()),
        ("an empty secret", Some(&empty), good.clone()),
        ("an unknown client", Some(&unknown), good.clone()),
        ("a public client with a secret", Some(&public), good.clone()),
        ("another client's secret", Some(&other), good.clone()),
        ("a confidential client with its id alone", None, with_id),
        ("a secret in the body", Some(&auth), with_secret),
    ];
    for (name, auth, params) in cases {
        assert_eq!(
            answer(&mut f, auth, &params)?,
            refused(401, "invalid_client"),
            "{name}"
        );
    }
    let t = tokens(&f.redeem(&code, NOW)?)?;
    assert_eq!(t.token_type, "Bearer", "none of them spent the code");
    Ok(())
}

#[test]
fn a_code_that_is_not_valid_for_this_request_is_invalid_grant_and_stays_unspent() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let v = verifier();
    let auth = basic(CLIENT, &f.secret);
    let other = basic(OPEN, &f.open_secret);
    let good = form(&code, &v);
    let mut flipped = v.clone();
    flipped.replace_range(..1, "e");
    let challenge = query(&[], &[])?;
    let plain = challenge
        .split('&')
        .find_map(|p| p.strip_prefix("code_challenge="))
        .ok_or("no challenge")?
        .to_owned();
    let uppercased = CB.to_uppercase();
    let unknown = "A".repeat(43);
    let alphabet = "*".repeat(43);
    let cases: Vec<Named> = vec![
        (
            "an unknown code",
            Some(&auth),
            with(good.clone(), &[("code", &unknown)], &[]),
        ),
        (
            "a short code",
            Some(&auth),
            with(good.clone(), &[("code", "short")], &[]),
        ),
        (
            "a code of another alphabet",
            Some(&auth),
            with(good.clone(), &[("code", &alphabet)], &[]),
        ),
        ("another client's code", Some(&other), good.clone()),
        (
            "a trailing slash",
            Some(&auth),
            with(
                good.clone(),
                &[("redirect_uri", "https://app.example/cb/")],
                &[],
            ),
        ),
        (
            "another case",
            Some(&auth),
            with(good.clone(), &[("redirect_uri", &uppercased)], &[]),
        ),
        (
            "a query",
            Some(&auth),
            with(
                good.clone(),
                &[("redirect_uri", "https://app.example/cb?x=1")],
                &[],
            ),
        ),
        (
            "another path",
            Some(&auth),
            with(
                good.clone(),
                &[("redirect_uri", "https://app.example/other")],
                &[],
            ),
        ),
        (
            "a wrong verifier",
            Some(&auth),
            with(good.clone(), &[("code_verifier", &flipped)], &[]),
        ),
        (
            "the challenge as the verifier",
            Some(&auth),
            with(good.clone(), &[("code_verifier", &plain)], &[]),
        ),
        (
            "no verifier",
            Some(&auth),
            with(good.clone(), &[], &["code_verifier"]),
        ),
    ];
    for (name, auth, params) in cases {
        assert_eq!(
            answer(&mut f, auth, &params)?,
            refused(400, "invalid_grant"),
            "{name}"
        );
    }
    assert_eq!(
        f.redeem(&code, NOW)?.status(),
        200,
        "the code was not spent by any of them"
    );
    Ok(())
}

#[test]
fn a_code_is_good_until_its_lifetime_and_not_at_it() -> Result {
    for (at, status) in [
        (NOW.secs() + 59, 200),
        (NOW.secs() + 60, 400),
        (NOW.secs() + 61, 400),
    ] {
        let mut f = Fixture::new()?;
        let code = f.code(&[])?;
        let r = f.redeem(&code, UnixTime::new(at))?;
        assert_eq!(r.status().as_u16(), status, "at {at}");
        if status == 400 {
            assert_eq!(error_of(&r), refused(400, "invalid_grant"));
        }
    }
    Ok(())
}

#[test]
fn a_verifier_with_a_plus_is_refused_though_its_s256_is_the_challenge() -> Result {
    let good: String = ('a'..='z').chain('A'..='Q').collect();
    let plus = format!("{}+", &good[..42]);
    for (verifier, status) in [(good, 200), (plus, 400)] {
        let mut f = Fixture::new()?;
        let challenge = token_rig::digest_of(&verifier).to_b64url();
        let code = f.code(&[("code_challenge", &challenge)])?;
        let auth = basic(CLIENT, &f.secret);
        let r = f.exchange(&request(Some(&auth), &form(&code, &verifier))?, NOW)?;
        assert_eq!(r.status().as_u16(), status, "{verifier}");
    }
    Ok(())
}

#[test]
fn a_public_client_exchanges_with_its_id_alone_and_never_with_a_secret() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[("client_id", PUBLIC)])?;
    let v = verifier();
    let good = with(form(&code, &v), &[("client_id", PUBLIC)], &[]);
    for secret in ["any", ""] {
        assert_eq!(
            answer(&mut f, Some(&basic(PUBLIC, secret)), &good)?,
            refused(401, "invalid_client"),
            "the secret {secret:?}"
        );
    }
    let r = f.exchange(&request(None, &good)?, NOW)?;
    let t = tokens(&r)?;
    assert_eq!(t.scope, "openid");
    assert_eq!(
        f.rows(NOW)
            .get(&Key::Access(secret_digest(&t.access_token)))
            .map(Record::encode),
        Some(access_bytes(
            PUBLIC,
            "alice",
            &["openid"],
            NOW.secs() + 3_600
        ))
    );
    Ok(())
}

#[test]
fn a_verifier_is_accepted_only_for_a_code_that_was_issued_with_a_challenge() -> Result {
    let drop = ["code_challenge", "code_challenge_method"];
    let mut f = Fixture::new()?;
    let v = verifier();
    let auth = basic(OPEN, &f.open_secret);
    let code = f.code_without(&[("client_id", OPEN)], &drop)?;
    assert_eq!(
        answer(&mut f, Some(&auth), &form(&code, &v))?,
        refused(400, "invalid_grant"),
        "a downgrade: a verifier for a code with no challenge"
    );
    let bare = with(form(&code, &v), &[], &["code_verifier"]);
    let r = f.exchange(&request(Some(&auth), &bare)?, NOW)?;
    assert_eq!(r.status(), 200, "the refusal did not spend the code");
    let with_challenge = f.code(&[("client_id", OPEN)])?;
    assert_eq!(
        answer(
            &mut f,
            Some(&auth),
            &with(form(&with_challenge, &v), &[], &["code_verifier"])
        )?,
        refused(400, "invalid_grant"),
        "a challenge needs its verifier"
    );
    let r = f.exchange(&request(Some(&auth), &form(&with_challenge, &v))?, NOW)?;
    assert_eq!(r.status(), 200);
    Ok(())
}
