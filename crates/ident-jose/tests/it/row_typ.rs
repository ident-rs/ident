use ident_base::UnixTime;
use ident_jose::{
    Audience, Error, Header, Hs256, Issuer, Jwt, Leeway, Policy, SecretJwk, TokenKind, Typ,
    Unsigned,
};
use ident_testkit::vector;
use ident_testkit::vectors::{Json, Outcome, assert_verdict, run};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
struct Claims {
    iss: String,
    aud: String,
    exp: u64,
    iat: u64,
}

struct AccessToken;
struct ClientAssertion;
struct Untyped;

impl TokenKind for AccessToken {
    const TYP: Typ = Typ::ACCESS_TOKEN;
    type Claims = Claims;
}

impl TokenKind for ClientAssertion {
    const TYP: Typ = Typ::CLIENT_AUTHENTICATION;
    type Claims = Claims;
}

impl TokenKind for Untyped {
    const TYP: Typ = Typ::Generic;
    type Claims = Claims;
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    AccessToken,
    ClientAssertion,
    Generic,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Op {
    JwtClaims,
    JwtIssue,
}

#[derive(Deserialize)]
struct Settings {
    iss: String,
    aud: String,
    leeway: u64,
}

#[derive(Deserialize)]
struct Expect {
    ok: bool,
    kind: Option<String>,
    typ: Option<String>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    op: Op,
    token_kind: Kind,
    jwk: Json,
    jwt: Option<String>,
    claims: Option<Claims>,
    policy: Settings,
    now: u64,
    expect: Expect,
}

#[derive(Deserialize)]
struct Head {
    typ: String,
}

fn token<K: TokenKind<Claims = Claims>>(case: &Case) -> Result<String, Error> {
    if let (Op::JwtIssue, Some(claims)) = (&case.op, &case.claims) {
        let key = SecretJwk::decode(case.jwk.text().as_bytes())?.signing_key::<Hs256>()?;
        let token = Unsigned::jwt::<K>(Header::new(), claims)?.sign(&key)?;
        return Ok(token.as_str().to_owned());
    }
    Ok(case.jwt.clone().unwrap_or_default())
}

fn read<K: TokenKind<Claims = Claims>>(case: &Case) -> Result<Option<String>, Error> {
    let policy = Policy::<K>::new(
        Issuer::new(&case.policy.iss)?,
        Audience::new(&case.policy.aud)?,
        Leeway::new(case.policy.leeway)?,
    )?;
    let token = token::<K>(case)?;
    let key = SecretJwk::decode(case.jwk.text().as_bytes())?.verify_key::<Hs256>()?;
    let claims = Jwt::parse(&token)?
        .verify(&key)?
        .claims(&policy, UnixTime::new(case.now))?;
    assert_eq!(claims.iss, case.policy.iss, "{}", case.id);
    let head = token.split('.').next().unwrap_or_default();
    let head = ident_base::b64url_decode(head).unwrap_or_default();
    Ok(serde_json::from_slice(&head)
        .ok()
        .map(|head: Head| head.typ))
}

#[test]
fn typ_cases() {
    let mut issued = 0;
    let tally = run::<Case>(vector!("jose-derived/typ.json"), 37, |case| {
        let outcome = match case.token_kind {
            Kind::AccessToken => read::<AccessToken>(case),
            Kind::ClientAssertion => read::<ClientAssertion>(case),
            Kind::Generic => read::<Untyped>(case),
        };
        assert_verdict(
            &outcome,
            case.expect.ok,
            case.expect.kind.as_deref(),
            |e| e.kind(),
            &case.id,
        );
        if let Op::JwtIssue = case.op {
            issued += 1;
            assert_eq!(outcome.ok().flatten(), case.expect.typ, "{}", case.id);
        }
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked(), issued), (37, 37, 3));
}
