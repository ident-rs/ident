use ident_testkit::vectors::{Outcome, run};
use ident_webauthn_rp::{
    AuthenticationResponse, CredentialId, Key, RegistrationResponse, Transport,
};
use serde::Deserialize;

use crate::finish::finish;
use crate::hex::hex_opt;

#[derive(Deserialize)]
struct Expect {
    ok: bool,
    kind: Option<String>,
    #[serde(default, deserialize_with = "hex_opt")]
    credential_id: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "hex_opt")]
    user_handle: Option<Vec<u8>>,
    #[serde(default)]
    transports: Vec<String>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    op: String,
    input_text: String,
    expect: Expect,
}

const WORDS: [(&str, &str); 2] = [
    ("Malformed", "input is not well-formed"),
    ("TooLarge", "input exceeds a size bound"),
];

fn refused(c: &Case, text: &str) {
    assert!(!c.expect.ok, "{}: refused: {text}", c.id);
    let said = WORDS
        .iter()
        .find(|(_, start)| text.starts_with(start))
        .map(|(kind, _)| *kind);
    assert!(
        said.is_some(),
        "{}: not in this crate's words: {text}",
        c.id
    );
    if let Some(kind) = c.expect.kind.as_deref() {
        assert_eq!(said, Some(kind), "{}: kind", c.id);
    }
}

pub(crate) fn cases() {
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/response-json.json"),
        11,
        |c| {
            if c.op != "authentication_response_json" || c.id.starts_with("authentication-ext-") {
                return Outcome::NotApplicable;
            }
            match serde_json::from_str::<AuthenticationResponse>(&c.input_text) {
                Ok(response) => {
                    assert!(c.expect.ok, "{}: read, the oracle refuses it", c.id);
                    let want = c
                        .expect
                        .credential_id
                        .as_deref()
                        .ok_or("the oracle names no credential id")
                        .and_then(|id| CredentialId::from_bytes(id).map_err(|_| "no such id"))
                        .map(Key::Credential);
                    let found = response.locate();
                    assert_eq!(Ok(found.credential().clone()), want, "{}: credential", c.id);
                    assert_eq!(
                        found.user().map(|user| user.as_bytes()),
                        c.expect.user_handle.as_deref(),
                        "{}: user handle",
                        c.id
                    );
                }
                Err(err) => refused(c, &err.to_string()),
            }
            Outcome::Checked
        },
    );
    assert_eq!((tally.total(), tally.checked()), (43, 11));
}

const NO_JSON: [&str; 2] = ["registration-not-json", "registration-empty-text"];

#[derive(Deserialize)]
struct Signed {
    challenge: String,
}

#[derive(Deserialize)]
struct Inner {
    #[serde(rename = "clientDataJSON")]
    client_data: String,
}

#[derive(Deserialize)]
struct Outer {
    response: Inner,
}

fn challenge(text: &str) -> Result<Vec<u8>, String> {
    let outer = serde_json::from_str::<Outer>(text).map_err(|e| e.to_string())?;
    let json = ident_base::b64url_decode(&outer.response.client_data).map_err(|e| e.to_string())?;
    let signed = serde_json::from_slice::<Signed>(&json).map_err(|e| e.to_string())?;
    ident_base::b64url_decode(&signed.challenge).map_err(|e| e.to_string())
}

fn registered(c: &Case, response: &RegistrationResponse) -> Result<(Vec<u8>, Vec<String>), String> {
    let done = finish(response, &challenge(&c.input_text)?)?;
    let names = done.credential().transports().iter().map(Transport::as_str);
    Ok((
        done.credential().id().as_bytes().to_vec(),
        names.map(str::to_string).collect(),
    ))
}

pub(crate) fn registrations() {
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/response-json.json"),
        21,
        |c| {
            if c.op != "registration_response_json" || c.id.starts_with("registration-ext-") {
                return Outcome::NotApplicable;
            }
            match serde_json::from_str::<RegistrationResponse>(&c.input_text) {
                Ok(response) => {
                    assert!(c.expect.ok, "{}: read, the oracle refuses it", c.id);
                    let want = c.expect.credential_id.clone().unwrap_or_default();
                    assert_eq!(response.id().as_bytes(), want, "{}: credential", c.id);
                    assert_eq!(
                        registered(c, &response),
                        Ok((want, c.expect.transports.clone())),
                        "{}: finished",
                        c.id
                    );
                }
                Err(err) if NO_JSON.contains(&c.id.as_str()) => {
                    assert!(!c.expect.ok, "{}: refused: {err}", c.id);
                    assert!(!err.is_data(), "{}: the format's own refusal: {err}", c.id);
                }
                Err(err) => refused(c, &err.to_string()),
            }
            Outcome::Checked
        },
    );
    assert_eq!((tally.total(), tally.checked()), (43, 21));
}
