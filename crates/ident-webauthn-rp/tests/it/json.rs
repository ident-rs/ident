use std::collections::BTreeMap;

use ident_base::Digest;
use ident_webauthn_rp::{
    AuthenticationResponse, CredentialId, Key, MAX_CLIENT_DATA_JSON, MAX_CREDENTIAL_ID,
    MAX_USER_HANDLE, RegistrationResponse, Transport,
};
use serde::Deserialize;
use serde::de::value::{BytesDeserializer, Error as ValueError};
use serde::de::{DeserializeOwned, Deserializer, IntoDeserializer};

use crate::finish;
use crate::rig;
use finish::finish;
use rig::{ID, USER, client_data, device, sha};

const ID_TEXT: &str = "dmlydHVhbC1jcmVkZW50aWFs";
const CLIENT_DATA: &str = "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRayIsIm9yaWdpbiI6Imh0dHBzOi8vZXhhbXBsZS5vcmcifQ";
const AUTHENTICATOR_DATA: &str = "v6vDdDKViwYzYNOtZGHJxHNa5_jt1GWSpeDwFFKy5LUFAAAAAQ";
const SIGNATURE: &str = "MAYCAQECAQE";
const USER_HANDLE: &str = "dXNlci1oYW5kbGU";
const FIXED: &str = r#"{"id":"dmlydHVhbC1jcmVkZW50aWFs","rawId":"dmlydHVhbC1jcmVkZW50aWFs","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRayIsIm9yaWdpbiI6Imh0dHBzOi8vZXhhbXBsZS5vcmcifQ","authenticatorData":"v6vDdDKViwYzYNOtZGHJxHNa5_jt1GWSpeDwFFKy5LUFAAAAAQ","signature":"MAYCAQECAQE","userHandle":"dXNlci1oYW5kbGU"},"clientExtensionResults":{}}"#;
const MALFORMED: &str = "input is not well-formed; reject the request, it cannot be repaired";
const TOO_LARGE: &str = "input exceeds a size bound; reject the request";
const MALFORMED_AT_9: &str =
    "input is not well-formed at authentication step 9; reject the request, it cannot be repaired";
const NAMED: [&str; 9] = [
    "id",
    "rawId",
    "type",
    "response",
    "clientExtensionResults",
    "clientDataJSON",
    "authenticatorData",
    "signature",
    "userHandle",
];
const SIGNATURE_BYTES: [u8; 8] = [0x30, 6, 2, 1, 1, 2, 1, 1];
const INNER: &str = "<the response object>";

type Pairs = Vec<(&'static str, String)>;

#[derive(Debug, PartialEq)]
struct Keys {
    ceremony: Key,
    credential: Key,
    user: Option<Vec<u8>>,
}

#[derive(Clone)]
struct Body {
    outer: Pairs,
    inner: Pairs,
}

fn quote(text: &str) -> String {
    format!("\"{text}\"")
}

fn render(pairs: &[(&str, String)]) -> String {
    let members: Vec<String> = pairs
        .iter()
        .map(|(name, value)| format!("\"{name}\":{value}"))
        .collect();
    format!("{{{}}}", members.join(","))
}

impl Body {
    fn fixed() -> Self {
        Self {
            outer: vec![
                ("id", quote(ID_TEXT)),
                ("rawId", quote(ID_TEXT)),
                ("type", quote("public-key")),
                ("response", INNER.to_owned()),
                ("clientExtensionResults", "{}".to_owned()),
            ],
            inner: vec![
                ("clientDataJSON", quote(CLIENT_DATA)),
                ("authenticatorData", quote(AUTHENTICATOR_DATA)),
                ("signature", quote(SIGNATURE)),
                ("userHandle", quote(USER_HANDLE)),
            ],
        }
    }

    fn created() -> Self {
        Self {
            inner: vec![
                ("clientDataJSON", quote(CREATED_CLIENT_DATA)),
                ("attestationObject", quote(ATTESTATION_OBJECT)),
                ("transports", r#"["internal","hybrid"]"#.to_owned()),
            ],
            ..Self::fixed()
        }
    }

    fn text(&self) -> String {
        let inner = render(&self.inner);
        let outer: Pairs = self
            .outer
            .iter()
            .map(|(name, value)| (*name, value.replace(INNER, &inner)))
            .collect();
        render(&outer)
    }

    fn level(&mut self, name: &str) -> &mut Pairs {
        if self.outer.iter().any(|(held, _)| *held == name) {
            &mut self.outer
        } else {
            &mut self.inner
        }
    }

    fn set(&self, name: &str, value: &str) -> Self {
        let mut body = self.clone();
        for (held, slot) in body.level(name) {
            if *held == name {
                *slot = value.to_owned();
            }
        }
        body
    }

    fn without(&self, name: &str) -> Self {
        let mut body = self.clone();
        body.level(name).retain(|(held, _)| *held != name);
        body
    }

    fn twice(&self, name: &str) -> Self {
        let mut body = self.clone();
        let level = body.level(name);
        let copies: Pairs = level
            .iter()
            .filter(|(held, _)| *held == name)
            .cloned()
            .collect();
        level.extend(copies);
        body
    }

    fn plus(&self, outer: bool, name: &'static str, value: &str) -> Self {
        let mut body = self.clone();
        let level = if outer {
            &mut body.outer
        } else {
            &mut body.inner
        };
        level.push((name, value.to_owned()));
        body
    }

    fn reversed(&self) -> Self {
        Self {
            outer: self.outer.iter().rev().cloned().collect(),
            inner: self.inner.iter().rev().cloned().collect(),
        }
    }

    fn id_pair(&self, text: &str) -> Self {
        self.set("id", &quote(text)).set("rawId", &quote(text))
    }
}

fn keys_of(response: &AuthenticationResponse) -> Keys {
    let found = response.locate();
    Keys {
        ceremony: found.ceremony().clone(),
        credential: found.credential().clone(),
        user: found.user().map(|user| user.as_bytes().to_vec()),
    }
}

fn parsed<T: DeserializeOwned>(body: &str) -> Result<T, String> {
    serde_json::from_str::<T>(body).map_err(|e| {
        let text = e.to_string();
        text.rsplit_once(" at line ")
            .map_or_else(|| text.clone(), |(head, _)| head.to_owned())
    })
}

fn read(body: &str) -> Result<Keys, String> {
    parsed::<AuthenticationResponse>(body).map(|response| keys_of(&response))
}

fn expected(id: &[u8], user: Option<&[u8]>) -> Result<Keys, String> {
    Ok(Keys {
        ceremony: Key::Ceremony(Digest::from_bytes(sha(&[9; 32]))),
        credential: Key::Credential(CredentialId::from_bytes(id).map_err(|e| e.to_string())?),
        user: user.map(<[u8]>::to_vec),
    })
}

fn refused(body: &Body, text: &str) -> Result<(), String> {
    let seen = read(&body.text());
    if seen == Err(text.to_owned()) {
        Ok(())
    } else {
        Err(format!("wanted `{text}`, got {seen:?} for {}", body.text()))
    }
}

fn parts() -> [Vec<u8>; 3] {
    [
        client_data("webauthn.get", &[9; 32]),
        [&sha(b"example.org")[..], &[5], &[0, 0, 0, 1]].concat(),
        SIGNATURE_BYTES.to_vec(),
    ]
}

#[test]
fn a_response_is_read_from_this_text() -> Result<(), String> {
    assert_eq!(Body::fixed().text(), FIXED);
    let keys = expected(ID, Some(USER))?;
    assert_eq!(read(FIXED), Ok(keys));
    let [json, data, signature] = parts();
    for (text, bytes) in [
        (ID_TEXT, ID),
        (CLIENT_DATA, json.as_slice()),
        (AUTHENTICATOR_DATA, data.as_slice()),
        (SIGNATURE, signature.as_slice()),
        (USER_HANDLE, USER),
    ] {
        let decoded = ident_base::b64url_decode(text).map_err(|e| e.to_string())?;
        assert_eq!(decoded.as_slice(), bytes, "{text}");
    }
    let built = AuthenticationResponse::new(ID, &json, &data, &signature, Some(USER))
        .map_err(|e| e.to_string())?;
    assert_eq!(read(FIXED), Ok(keys_of(&built)));
    assert_eq!(
        read(&Body::fixed().reversed().text()),
        expected(ID, Some(USER))
    );
    for body in [
        Body::fixed().without("userHandle"),
        Body::fixed().set("userHandle", "\"\""),
    ] {
        assert_eq!(read(&body.text()), expected(ID, None), "{}", body.text());
    }
    Ok(())
}

#[test]
fn a_missing_member_is_malformed() -> Result<(), String> {
    for name in NAMED.iter().take(8) {
        refused(&Body::fixed().without(name), MALFORMED)?;
    }
    assert_eq!(read("{}"), Err(MALFORMED.to_owned()));
    assert_eq!(read(r#"{"response":{}}"#), Err(MALFORMED.to_owned()));
    Ok(())
}

#[test]
fn a_member_named_twice_is_malformed() -> Result<(), String> {
    for name in NAMED {
        refused(&Body::fixed().twice(name), MALFORMED)?;
    }
    Ok(())
}

#[test]
fn a_member_of_another_json_type_is_malformed_in_this_crates_words() -> Result<(), String> {
    for name in NAMED {
        let object = matches!(name, "response" | "clientExtensionResults");
        let last = if object { r#""MARKER""# } else { "{}" };
        for value in [
            "null",
            "true",
            "424242",
            "-424242",
            "4.25",
            "[]",
            r#"["MARKER"]"#,
            last,
        ] {
            refused(&Body::fixed().set(name, value), MALFORMED)?;
        }
    }
    for body in [
        "null",
        "true",
        "424242",
        "-424242",
        "4.25",
        "[]",
        r#""MARKER""#,
        "[{}]",
    ] {
        assert_eq!(read(body), Err(MALFORMED.to_owned()), "{body}");
    }
    Ok(())
}

fn text_of<'de, D: Deserializer<'de>>(d: D) -> Option<String> {
    AuthenticationResponse::deserialize(d)
        .err()
        .map(|e| e.to_string())
}

fn invalid(expecting: &str) -> Option<String> {
    Some(format!("invalid type: byte array, expected {expecting}"))
}

fn member(name: &str) -> BTreeMap<&str, &'static [u8]> {
    BTreeMap::from([(name, &b"x"[..])])
}

fn in_response(name: &str) -> BTreeMap<&'static str, BTreeMap<&str, &'static [u8]>> {
    BTreeMap::from([("response", member(name))])
}

#[test]
fn a_value_json_does_not_have_is_the_formats_own_error() {
    let bytes = BytesDeserializer::<ValueError>::new(b"x");
    assert_eq!(text_of(bytes), invalid("an authentication response"));
    for (name, expecting) in [
        ("id", "a base64url text"),
        ("rawId", "a base64url text"),
        ("type", "the credential type"),
        ("response", "an assertion response"),
        ("clientExtensionResults", "client extension results"),
    ] {
        let d = IntoDeserializer::<ValueError>::into_deserializer(member(name));
        assert_eq!(text_of(d), invalid(expecting), "{name}");
    }
    for name in [
        "clientDataJSON",
        "authenticatorData",
        "signature",
        "userHandle",
    ] {
        let d = IntoDeserializer::<ValueError>::into_deserializer(in_response(name));
        assert_eq!(text_of(d), invalid("a base64url text"), "{name}");
    }
    let names: BTreeMap<&[u8], &str> = BTreeMap::from([(&b"x"[..], "y")]);
    let d = IntoDeserializer::<ValueError>::into_deserializer(names);
    assert_eq!(
        text_of(d),
        invalid("a member name of an authentication response")
    );
    let names: BTreeMap<&[u8], &str> = BTreeMap::from([(&b"x"[..], "y")]);
    let d =
        IntoDeserializer::<ValueError>::into_deserializer(BTreeMap::from([("response", names)]));
    assert_eq!(
        text_of(d),
        invalid("a member name of an assertion response")
    );
}

#[test]
fn base64url_is_unpadded_and_canonical() -> Result<(), String> {
    for text in ["AA==", "AA=", "+/8", "AB", "A", "A A", "AAAAA", "\u{e9}"] {
        let bad = quote(text);
        for body in [
            Body::fixed().id_pair(text),
            Body::fixed().set("clientDataJSON", &bad),
            Body::fixed().set("authenticatorData", &bad),
            Body::fixed().set("signature", &bad),
            Body::fixed().set("userHandle", &bad),
        ] {
            refused(&body, MALFORMED)?;
        }
    }
    Ok(())
}

#[test]
fn the_id_is_the_raw_ids_text_and_the_type_is_public_key() -> Result<(), String> {
    let shorter = ID_TEXT.get(..ID_TEXT.len() - 1).unwrap_or("");
    let changed = format!("{shorter}t");
    for text in [
        changed,
        shorter.to_owned(),
        ID_TEXT.to_uppercase(),
        String::new(),
    ] {
        for name in ["id", "rawId"] {
            refused(&Body::fixed().set(name, &quote(&text)), MALFORMED)?;
        }
    }
    for kind in ["x", "", "Public-Key", "public-key ", "webauthn.get"] {
        refused(&Body::fixed().set("type", &quote(kind)), MALFORMED)?;
    }
    Ok(())
}

const SIGNATURE_TEXT: usize = if cfg!(feature = "ml-dsa") { 6170 } else { 1366 };

#[test]
fn a_member_past_its_bound_is_too_large_before_it_is_decoded() -> Result<(), String> {
    for symbol in ["A", "*"] {
        refused(&Body::fixed().id_pair(&symbol.repeat(1365)), TOO_LARGE)?;
        refused(
            &Body::fixed().set("rawId", &quote(&symbol.repeat(1365))),
            TOO_LARGE,
        )?;
        for (name, size) in [
            ("clientDataJSON", 21847),
            ("authenticatorData", 21847),
            ("signature", SIGNATURE_TEXT + 1),
            ("userHandle", 87),
        ] {
            let body = Body::fixed().set(name, &quote(&symbol.repeat(size)));
            refused(&body, TOO_LARGE)?;
        }
    }
    refused(
        &Body::fixed().set("id", &quote(&"A".repeat(1365))),
        TOO_LARGE,
    )?;
    let at_bounds = Body::fixed()
        .id_pair(&"A".repeat(1364))
        .set("signature", &quote(&"A".repeat(SIGNATURE_TEXT)))
        .set("userHandle", &quote(&"A".repeat(86)));
    let zeros = Keys {
        user: Some(vec![0; MAX_USER_HANDLE]),
        credential: Key::Credential(
            CredentialId::from_bytes(&[0; MAX_CREDENTIAL_ID]).map_err(|e| e.to_string())?,
        ),
        ..expected(ID, None)?
    };
    assert_eq!(read(&at_bounds.text()), Ok(zeros));
    let fixed =
        String::from_utf8(client_data("webauthn.get", &[9; 32])).map_err(|e| e.to_string())?;
    let head = fixed.strip_suffix('}').ok_or("no closing brace")?;
    let filler = "a".repeat(MAX_CLIENT_DATA_JSON - head.len() - ",\"x\":\"\"}".len());
    let full = format!("{head},\"x\":\"{filler}\"}}");
    assert_eq!(full.len(), MAX_CLIENT_DATA_JSON);
    let body = Body::fixed().set(
        "clientDataJSON",
        &quote(&ident_base::b64url_encode(full.as_bytes())),
    );
    assert_eq!(read(&body.text()), expected(ID, Some(USER)));
    Ok(())
}

#[test]
fn members_this_crate_does_not_name_are_not_read() {
    let results =
        r#"{"appid":true,"vendorThing":{"a":[1,{"b":null}]},"prf":{"enabled":true,"extra":7}}"#;
    let body = Body::fixed()
        .plus(true, "authenticatorAttachment", r#""platform""#)
        .plus(
            true,
            "x",
            r#"{"id":"MARKER","rawId":"MARKER","response":{"signature":"MARKER"}}"#,
        )
        .plus(true, "x", "7")
        .plus(true, "Id", r#""MARKER""#)
        .plus(true, "signature", r#""MARKER""#)
        .plus(false, "extra", r#"{"id":"MARKER"}"#)
        .plus(false, "extra", "[1,2]")
        .plus(false, "id", r#""MARKER""#)
        .plus(false, "clientdatajson", r#"{"a":"MARKER"}"#)
        .set("clientExtensionResults", results);
    assert_eq!(
        read(&body.text()),
        expected(ID, Some(USER)),
        "{}",
        body.text()
    );
}

#[test]
fn a_refusal_of_the_byte_reader_is_passed_on_with_its_step() -> Result<(), String> {
    let json =
        String::from_utf8(client_data("webauthn.get", &[9; 32])).map_err(|e| e.to_string())?;
    let twice = json.replacen(
        "\"type\":\"webauthn.get\"",
        "\"type\":\"webauthn.get\",\"type\":\"webauthn.get\"",
        1,
    );
    assert_ne!(twice, json);
    for client in [
        ident_base::b64url_encode(b"not json"),
        ident_base::b64url_encode(twice.as_bytes()),
        String::new(),
    ] {
        refused(
            &Body::fixed().set("clientDataJSON", &quote(&client)),
            MALFORMED_AT_9,
        )?;
    }
    let [_, data, _] = parts();
    for short in [
        Vec::new(),
        vec![0],
        data.iter().copied().cycle().take(36).collect(),
    ] {
        let text = ident_base::b64url_encode(&short);
        refused(
            &Body::fixed().set("authenticatorData", &quote(&text)),
            MALFORMED,
        )?;
    }
    Ok(())
}

const CREATED_CLIENT_DATA: &str = "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRayIsIm9yaWdpbiI6Imh0dHBzOi8vZXhhbXBsZS5vcmcifQ";
const ATTESTATION_OBJECT: &str = "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YViWv6vDdDKViwYzYNOtZGHJxHNa5_jt1GWSpeDwFFKy5LVFAAAAAAcHBwcHBwcHBwcHBwcHBwcAEnZpcnR1YWwtY3JlZGVudGlhbKUBAgMmIAEhWCBZGrdx67z9bZy5CU0QZSit0aadRMLB9ifwiexYucYa3yJYIJ9Oar8NBFwMaTo8aK18l8pyvmTe9KJv7NJj3ZipJ4Dw";
const CREATED: &str = r#"{"id":"dmlydHVhbC1jcmVkZW50aWFs","rawId":"dmlydHVhbC1jcmVkZW50aWFs","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRayIsIm9yaWdpbiI6Imh0dHBzOi8vZXhhbXBsZS5vcmcifQ","attestationObject":"o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YViWv6vDdDKViwYzYNOtZGHJxHNa5_jt1GWSpeDwFFKy5LVFAAAAAAcHBwcHBwcHBwcHBwcHBwcAEnZpcnR1YWwtY3JlZGVudGlhbKUBAgMmIAEhWCBZGrdx67z9bZy5CU0QZSit0aadRMLB9ifwiexYucYa3yJYIJ9Oar8NBFwMaTo8aK18l8pyvmTe9KJv7NJj3ZipJ4Dw","transports":["internal","hybrid"]},"clientExtensionResults":{}}"#;
const MALFORMED_AT_6: &str =
    "input is not well-formed at registration step 6; reject the request, it cannot be repaired";
const MALFORMED_AT_13: &str =
    "input is not well-formed at registration step 13; reject the request, it cannot be repaired";
const ANOTHER_ID: &str =
    "credential id is too long or differs from the raw id; reject the credential";
const CREATED_NAMED: [&str; 8] = [
    "id",
    "rawId",
    "type",
    "response",
    "clientExtensionResults",
    "clientDataJSON",
    "attestationObject",
    "transports",
];

type Made = (Key, Vec<u8>);

fn made_of(response: &RegistrationResponse) -> Made {
    (response.locate(), response.id().as_bytes().to_vec())
}

fn made(body: &Body) -> Result<Made, String> {
    parsed::<RegistrationResponse>(&body.text()).map(|response| made_of(&response))
}

fn ours() -> Result<Made, String> {
    Ok((
        Key::Ceremony(Digest::from_bytes(sha(&[9; 32]))),
        ID.to_vec(),
    ))
}

fn unmade(body: &Body, text: &str) -> Result<(), String> {
    let seen = made(body);
    if seen == Err(text.to_owned()) {
        Ok(())
    } else {
        Err(format!("wanted `{text}`, got {seen:?} for {}", body.text()))
    }
}

fn creation() -> Result<(Vec<u8>, Vec<u8>), String> {
    let made = device(0).create(&[9; 32], true);
    Ok((made.client_data, made.attestation_object))
}

#[test]
fn a_registration_is_read_from_this_text() -> Result<(), String> {
    assert_eq!(Body::created().text(), CREATED);
    assert_eq!(made(&Body::created()), ours());
    let (json, object) = creation()?;
    for (text, bytes) in [
        (CREATED_CLIENT_DATA, json.as_slice()),
        (ATTESTATION_OBJECT, object.as_slice()),
    ] {
        let decoded = ident_base::b64url_decode(text).map_err(|e| e.to_string())?;
        assert_eq!(decoded.as_slice(), bytes, "{text}");
    }
    let built = RegistrationResponse::new(ID, &json, &object, &[]).map_err(|e| e.to_string())?;
    assert_eq!(Ok(made_of(&built)), ours());
    assert_eq!(made(&Body::created().reversed()), ours());
    assert_eq!(made(&Body::created().without("transports")), ours());
    let browser = Body::created()
        .plus(false, "authenticatorData", &quote(AUTHENTICATOR_DATA))
        .plus(false, "publicKey", &quote("MFkwEwYHKoZIzj0CAQ"))
        .plus(false, "publicKeyAlgorithm", "-7")
        .plus(true, "authenticatorAttachment", r#""platform""#);
    assert_eq!(made(&browser), ours());
    Ok(())
}

#[test]
fn a_registration_without_a_required_member_is_malformed() -> Result<(), String> {
    for name in CREATED_NAMED.iter().take(7) {
        unmade(&Body::created().without(name), MALFORMED)?;
    }
    for body in ["{}", r#"{"response":{}}"#, FIXED] {
        assert_eq!(
            parsed::<RegistrationResponse>(body).err().as_deref(),
            Some(MALFORMED),
            "{body}"
        );
    }
    assert_eq!(
        parsed::<AuthenticationResponse>(CREATED).err().as_deref(),
        Some(MALFORMED)
    );
    Ok(())
}

#[test]
fn a_registration_member_named_twice_is_malformed() -> Result<(), String> {
    for name in CREATED_NAMED {
        unmade(&Body::created().twice(name), MALFORMED)?;
    }
    unmade(
        &Body::created().set("transports", "[]").twice("transports"),
        MALFORMED,
    )
}

#[test]
fn a_registration_member_of_another_json_type_is_malformed_in_this_crates_words()
-> Result<(), String> {
    for name in CREATED_NAMED {
        let object = matches!(name, "response" | "clientExtensionResults");
        let last = if object { r#""MARKER""# } else { "{}" };
        let list = if name == "transports" {
            [r#""MARKER""#, r#"[["usb"]]"#]
        } else {
            ["[]", r#"["MARKER"]"#]
        };
        for value in ["null", "true", "424242", "-424242", "4.25", last]
            .into_iter()
            .chain(list)
        {
            unmade(&Body::created().set(name, value), MALFORMED)?;
        }
    }
    for entry in ["null", "true", "424242", "-424242", "4.25", "[]", "{}"] {
        for list in [format!("[{entry}]"), format!(r#"["usb",{entry}]"#)] {
            unmade(&Body::created().set("transports", &list), MALFORMED)?;
        }
    }
    for body in [
        "null",
        "true",
        "424242",
        "-424242",
        "4.25",
        "[]",
        r#""MARKER""#,
    ] {
        assert_eq!(
            parsed::<RegistrationResponse>(body).err().as_deref(),
            Some(MALFORMED),
            "{body}"
        );
    }
    Ok(())
}

fn text_of_registration<'de, D: Deserializer<'de>>(d: D) -> Option<String> {
    RegistrationResponse::deserialize(d)
        .err()
        .map(|e| e.to_string())
}

#[test]
fn a_registration_value_json_does_not_have_is_the_formats_own_error() {
    let bytes = BytesDeserializer::<ValueError>::new(b"x");
    assert_eq!(
        text_of_registration(bytes),
        invalid("a registration response")
    );
    let d = IntoDeserializer::<ValueError>::into_deserializer(member("response"));
    assert_eq!(text_of_registration(d), invalid("an attestation response"));
    for (name, expecting) in [
        ("clientDataJSON", "a base64url text"),
        ("attestationObject", "a base64url text"),
        ("transports", "a list of transport names"),
    ] {
        let d = IntoDeserializer::<ValueError>::into_deserializer(in_response(name));
        assert_eq!(text_of_registration(d), invalid(expecting), "{name}");
    }
    let lists: BTreeMap<&str, Vec<&[u8]>> = BTreeMap::from([("transports", vec![&b"usb"[..]])]);
    let d =
        IntoDeserializer::<ValueError>::into_deserializer(BTreeMap::from([("response", lists)]));
    assert_eq!(text_of_registration(d), invalid("a transport name"));
    let names: BTreeMap<&[u8], &str> = BTreeMap::from([(&b"x"[..], "y")]);
    let d = IntoDeserializer::<ValueError>::into_deserializer(names);
    assert_eq!(
        text_of_registration(d),
        invalid("a member name of a registration response")
    );
    let names: BTreeMap<&[u8], &str> = BTreeMap::from([(&b"x"[..], "y")]);
    let d =
        IntoDeserializer::<ValueError>::into_deserializer(BTreeMap::from([("response", names)]));
    assert_eq!(
        text_of_registration(d),
        invalid("a member name of an attestation response")
    );
}

#[test]
fn a_registrations_base64url_is_unpadded_and_canonical() -> Result<(), String> {
    for text in ["AA==", "AA=", "+/8", "AB", "A", "A A", "AAAAA", "\u{e9}"] {
        let bad = quote(text);
        for body in [
            Body::created().id_pair(text),
            Body::created().set("clientDataJSON", &bad),
            Body::created().set("attestationObject", &bad),
        ] {
            unmade(&body, MALFORMED)?;
        }
    }
    unmade(&Body::created().set("id", &quote("AA")), MALFORMED)?;
    unmade(
        &Body::created().set("type", &quote("webauthn.create")),
        MALFORMED,
    )
}

#[test]
fn a_registration_member_past_its_bound_is_too_large_before_it_is_decoded() -> Result<(), String> {
    for symbol in ["A", "*"] {
        unmade(&Body::created().id_pair(&symbol.repeat(1365)), TOO_LARGE)?;
        for (name, size) in [("clientDataJSON", 21847), ("attestationObject", 65537)] {
            let body = Body::created().set(name, &quote(&symbol.repeat(size)));
            unmade(&body, TOO_LARGE)?;
        }
    }
    for (name, size, text) in [
        ("clientDataJSON", 21846, MALFORMED_AT_6),
        ("attestationObject", 65536, MALFORMED_AT_13),
    ] {
        let body = Body::created().set(name, &quote(&"A".repeat(size)));
        unmade(&body, text)?;
    }
    Ok(())
}

#[test]
fn a_registrations_unnamed_members_are_not_read() {
    let results = r#"{"credProps":{"rk":true,"extra":"text"},"vendorThing":{"a":[1,{"b":null}]},"prf":{"enabled":true}}"#;
    let body = Body::created()
        .plus(true, "authenticatorAttachment", "7")
        .plus(
            true,
            "x",
            r#"{"id":"MARKER","response":{"attestationObject":"MARKER"}}"#,
        )
        .plus(true, "x", "7")
        .plus(true, "transports", r#""MARKER""#)
        .plus(false, "authenticatorData", r#""MARKER*""#)
        .plus(false, "authenticatorData", "null")
        .plus(false, "publicKey", r#"["MARKER"]"#)
        .plus(false, "publicKeyAlgorithm", r#""MARKER""#)
        .plus(false, "signature", r#""MARKER*""#)
        .plus(false, "attestationobject", r#"{"a":"MARKER"}"#)
        .set("clientExtensionResults", results);
    assert_eq!(made(&body), ours(), "{}", body.text());
}

fn kept(body: &Body) -> Result<Vec<Transport>, String> {
    let response = parsed::<RegistrationResponse>(&body.text())?;
    let registered = finish(&response, &[9; 32])?;
    Ok(registered.credential().transports().to_vec())
}

#[test]
fn the_transports_kept_are_those_this_crate_knows_once_each_in_order() {
    let all = r#"["internal","hybrid","smart-card","ble","nfc","usb"]"#;
    let mixed = r#"["carrier-pigeon","usb","","USB","usb ","\u006efc","usb","internal"]"#;
    let long = format!(r#"["{}","ble"]"#, "usb".repeat(40_000));
    let many = format!(r#"["nfc"{}]"#, r#","usb","nfc""#.repeat(5_000));
    for (list, transports) in [
        (
            all,
            &[
                Transport::Internal,
                Transport::Hybrid,
                Transport::SmartCard,
                Transport::Ble,
                Transport::Nfc,
                Transport::Usb,
            ][..],
        ),
        (
            mixed,
            &[Transport::Usb, Transport::Nfc, Transport::Internal],
        ),
        (r#"["carrier-pigeon"]"#, &[]),
        ("[]", &[]),
        (&long, &[Transport::Ble]),
        (&many, &[Transport::Nfc, Transport::Usb]),
    ] {
        let body = Body::created().set("transports", list);
        assert_eq!(kept(&body), Ok(transports.to_vec()), "{transports:?}");
    }
    assert_eq!(kept(&Body::created().without("transports")), Ok(vec![]));
    assert_eq!(
        kept(&Body::created()),
        Ok(vec![Transport::Internal, Transport::Hybrid])
    );
}

#[test]
fn a_refusal_of_a_registrations_byte_reader_is_passed_on_with_its_step() -> Result<(), String> {
    let twice = r#"{"type":"webauthn.create","type":"webauthn.create"}"#;
    for client in [
        ident_base::b64url_encode(b"not json"),
        ident_base::b64url_encode(twice.as_bytes()),
        String::new(),
    ] {
        let body = Body::created().set("clientDataJSON", &quote(&client));
        unmade(&body, MALFORMED_AT_6)?;
    }
    let (_, object) = creation()?;
    let short = object.get(..object.len() - 1).ok_or("short")?;
    for object in [&[][..], &[0xa0], short] {
        let text = quote(&ident_base::b64url_encode(object));
        let body = Body::created().set("attestationObject", &text);
        unmade(&body, MALFORMED_AT_13)?;
    }
    for id in [&b"another"[..], &[0], &[]] {
        let body = Body::created().id_pair(&ident_base::b64url_encode(id));
        unmade(&body, ANOTHER_ID)?;
    }
    Ok(())
}
