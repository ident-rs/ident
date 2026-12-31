use ident_base::UnixTime;
use ident_jose::{
    Audience, Error, ErrorKind, Issuer, Jwk, Jwt, Leeway, Policy, Rs256, SigningAlg, TokenKind,
    Typ, VerifyKey,
};
use ident_testkit::vector;
use ident_testkit::vectors::{Json, Outcome, run};
use serde::Deserialize;

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    nonce: String,
    exp: u64,
    iat: u64,
    at_hash: Option<String>,
    c_hash: Option<String>,
    name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    gender: Option<String>,
    birthdate: Option<String>,
    email: Option<String>,
    picture: Option<String>,
}

struct IdToken;

impl TokenKind for IdToken {
    const TYP: Typ = Typ::Generic;
    type Claims = Claims;
}

#[derive(Deserialize)]
struct KeyCase {
    jwk: Json,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    section: String,
    id_token: String,
    claims: Json,
    access_token: Option<String>,
    code: Option<String>,
    at_hash: Option<String>,
    c_hash: Option<String>,
}

fn key() -> Result<VerifyKey<Rs256>, Error> {
    let mut text = String::new();
    let tally = run::<KeyCase>(vector!("oidc-core/key.json"), 1, |case| {
        text = case.jwk.text().to_owned();
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (1, 1));
    Jwk::decode(text.as_bytes())?.verify_key()
}

fn read(token: &str, now: u64) -> Result<Claims, ErrorKind> {
    let policy = Issuer::new("https://server.example.com")
        .and_then(|iss| Policy::<IdToken>::new(iss, Audience::new("s6BhdRkqt3")?, Leeway::new(0)?));
    key()
        .and_then(|key| Jwt::parse(token)?.verify(&key))
        .and_then(|jwt| jwt.claims(&policy?, UnixTime::new(now)))
        .map_err(|e| e.kind())
}

fn cases(mut each: impl FnMut(&Case)) {
    let tally = run::<Case>(vector!("oidc-core/id-tokens.json"), 4, |case| {
        each(case);
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (4, 4));
}

#[test]
fn example_tokens_verify_and_read_back() {
    let (mut hashes, mut verified) = (0, 0);
    cases(|case| {
        // between iat 1311280970 and exp 1311281970
        let claims = read(&case.id_token, 1_311_281_000);
        assert_eq!(
            claims.as_ref().map_err(|e| *e),
            Ok(&case.claims.parse::<Claims>()),
            "{} ({})",
            case.id,
            case.section
        );
        verified += 1;
        for (octets, printed, stated) in [
            (
                &case.access_token,
                &case.at_hash,
                claims.as_ref().map(|c| c.at_hash.clone()),
            ),
            (
                &case.code,
                &case.c_hash,
                claims.as_ref().map(|c| c.c_hash.clone()),
            ),
        ] {
            assert_eq!(octets.is_some(), printed.is_some(), "{}", case.id);
            assert_eq!(stated.as_ref().ok(), Some(printed), "{}", case.id);
            if let (Some(octets), Some(printed)) = (octets, printed) {
                assert_eq!(
                    SigningAlg::Rs256.half_hash(octets.as_bytes()).as_ref(),
                    Some(printed),
                    "{}",
                    case.id
                );
                hashes += 1;
            }
        }
    });
    // A.2 has no hash, A.3 at_hash, A.4 c_hash, A.6 both
    assert_eq!((verified, hashes), (4, 4));
}

#[test]
fn expiry_is_judged_at_the_time_given() {
    cases(|case| {
        assert_eq!(
            read(&case.id_token, 1_311_281_969),
            Ok(case.claims.parse::<Claims>()),
            "{}",
            case.id
        );
        assert_eq!(
            read(&case.id_token, 1_311_281_970).map(|_| ()),
            Err(ErrorKind::Expired),
            "{}",
            case.id
        );
        assert_eq!(
            read(&case.id_token, 1_800_000_000).map(|_| ()),
            Err(ErrorKind::Expired),
            "{}",
            case.id
        );
    });
}
