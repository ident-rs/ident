use crate::common;

use common::{Check, address, digest, interop, pages, provider};
use ident_accounts::AccountId;
use ident_base::{Digest, b64url_encode};
use ident_host::{
    ClientsError, Deployment, EntryError, EntryRefusal, MAX_LIST_BYTES, MAX_LISTED, misread,
};
use ident_testkit::seeded;

const ID: &str = "https://id.example.org";
const API: &str = "https://api.example.org";

fn read(list: &str) -> Result<Result<(), ClientsError>, String> {
    let deployment = Deployment::new(address(ID)?, provider()?.lifetimes(), pages::none()?);
    Ok(deployment.with_clients(list).map(|_| ()))
}

type Entry = Vec<(&'static str, String)>;

fn web() -> Entry {
    vec![
        ("client_id", quoted("web")),
        (
            "redirect_uris",
            r#"["https://web.example.org/cb"]"#.to_owned(),
        ),
        (
            "post_logout_redirect_uris",
            r#"["https://web.example.org/out"]"#.to_owned(),
        ),
        ("token_endpoint_auth_method", quoted("client_secret_basic")),
        (
            "client_secret_sha256",
            quoted(&digest("a text drawn at random").to_b64url()),
        ),
        ("id_token_signed_response_alg", quoted("ML-DSA-65")),
        ("pkce_optional", "true".to_owned()),
        ("preauthorized", "true".to_owned()),
        ("refresh", "true".to_owned()),
        ("groups", r#"["staff","ops"]"#.to_owned()),
        ("resources", grants(&[(API, "read")])),
    ]
}

fn native() -> Entry {
    vec![
        ("client_id", quoted("native")),
        ("redirect_uris", r#"["http://127.0.0.1/cb"]"#.to_owned()),
        ("token_endpoint_auth_method", quoted("none")),
        ("id_token_signed_response_alg", quoted("ES256")),
    ]
}

fn api() -> Entry {
    vec![
        ("resource", quoted(API)),
        ("scope", quoted("read write")),
        ("access_token_signed_response_alg", quoted("RS256")),
    ]
}

fn key(alg: &str, out: &[&str]) -> Result<String, String> {
    let mut key = interop(alg)?;
    key.retain(|member, _| !out.contains(&member.as_str()));
    serde_json::to_string(&key).map_err(|e| e.to_string())
}

fn jwks(keys: &[&str]) -> String {
    format!(r#"{{"keys":[{}]}}"#, keys.join(","))
}

fn program() -> Result<Entry, String> {
    Ok(vec![
        ("client_id", quoted("nightly-notes")),
        ("jwks", jwks(&[&key("EdDSA", &["d"])?])),
        ("resources", grants(&[(API, "read")])),
    ])
}

fn quoted(text: &str) -> String {
    format!("\"{text}\"")
}

fn grants(grants: &[(&str, &str)]) -> String {
    let grants: Vec<String> = grants
        .iter()
        .map(|(resource, scope)| format!(r#"{{"resource":"{resource}","scope":"{scope}"}}"#))
        .collect();
    format!("[{}]", grants.join(","))
}

fn list(clients: &[Entry], resources: &[Entry]) -> String {
    with_programs(clients, &[], resources)
}

fn with_programs(clients: &[Entry], programs: &[Entry], resources: &[Entry]) -> String {
    let array = |entries: &[Entry]| -> String {
        let entries: Vec<String> = entries
            .iter()
            .map(|entry| {
                let members: Vec<String> = entry
                    .iter()
                    .map(|(name, value)| format!("\"{name}\":{value}"))
                    .collect();
                format!("{{{}}}", members.join(","))
            })
            .collect();
        entries.join(",")
    };
    format!(
        r#"{{"clients":[{}],"machines":[{}],"resources":[{}]}}"#,
        array(clients),
        array(programs),
        array(resources)
    )
}

fn by_position(entry: &Entry) -> String {
    let values: Vec<&str> = entry.iter().map(|(_, value)| value.as_str()).collect();
    format!("[{}]", values.join(","))
}

fn but(entry: Entry, member: &'static str, value: &str) -> Entry {
    let mut entry = without(entry, member);
    entry.push((member, value.to_owned()));
    entry
}

fn without(entry: Entry, member: &str) -> Entry {
    entry
        .into_iter()
        .filter(|(name, _)| *name != member)
        .collect()
}

const fn at(member: &'static str, why: EntryError) -> EntryRefusal {
    EntryRefusal { member, why }
}

#[test]
fn a_client_id_that_reads_as_an_account_id_is_refused() -> Check {
    let account = AccountId::generate(&mut seeded(5)).to_string();
    let entry = |id: &str| but(native(), "client_id", &quoted(id));
    let refused = Err(ClientsError::Client(
        1,
        at("client_id", EntryError::Account),
    ));
    assert_eq!(
        read(&list(&[native(), entry(&account)], &[]))?,
        refused,
        "{account}"
    );
    let same = b64url_encode(&[0; 16]);
    assert_eq!(read(&list(&[native(), entry(&same)], &[]))?, refused);
    let named = but(program()?, "client_id", &quoted(&account));
    assert_eq!(
        read(&with_programs(&[], &[named], &[api()]))?,
        Err(ClientsError::Machine(
            0,
            at("client_id", EntryError::Account)
        ))
    );
    let longer = format!("{account}A");
    assert_eq!(read(&list(&[native(), entry(&longer)], &[]))?, Ok(()));
    Ok(())
}

#[test]
fn one_refused_entry_refuses_the_whole_list() -> Check {
    assert_eq!(read(&list(&[web(), native()], &[api()]))?, Ok(()));
    assert_eq!(read(r#"{"clients":[]}"#)?, Ok(()));
    for groups in ["[]", "\"everybody\""] {
        let entry = but(native(), "groups", groups);
        assert_eq!(read(&list(&[entry], &[]))?, Ok(()), "{groups}");
    }
    let long = quoted(&"a".repeat(256));
    let zero = quoted(&format!("{}A", Digest::from_bytes([0; 32]).to_b64url()));
    let (empty, api_id, own) = (quoted(&digest("").to_b64url()), quoted(API), quoted(ID));
    let twice = grants(&[(API, "read"), (API, "write")]);
    let unlisted = grants(&[(ID, "read")]);
    let (admin, blank) = (grants(&[(API, "read admin")]), grants(&[(API, "")]));
    for (member, value, want) in [
        ("client_id", "\"\"", EntryError::Value),
        ("client_id", &long, EntryError::Value),
        ("client_id", "\"native\"", EntryError::Duplicate),
        ("client_id", &api_id, EntryError::Duplicate),
        ("client_id", &own, EntryError::Duplicate),
        ("redirect_uris", "[]", EntryError::Value),
        ("redirect_uris", r#"["web"]"#, EntryError::Value),
        ("redirect_uris", r#"["http://a.org/cb"]"#, EntryError::Value),
        ("post_logout_redirect_uris", r#"["out"]"#, EntryError::Value),
        (
            "post_logout_redirect_uris",
            r#"["http://a.org/out"]"#,
            EntryError::Value,
        ),
        (
            "id_token_signed_response_alg",
            "\"none\"",
            EntryError::Value,
        ),
        (
            "id_token_signed_response_alg",
            "\"es256\"",
            EntryError::Value,
        ),
        ("groups", r#"["ops","ops"]"#, EntryError::Value),
        ("groups", r#"["Staff"]"#, EntryError::Value),
        ("groups", r#"["a.b"]"#, EntryError::Value),
        ("client_secret_sha256", "\"secret\"", EntryError::Secret),
        ("client_secret_sha256", &zero, EntryError::Secret),
        ("client_secret_sha256", &empty, EntryError::Secret),
        ("token_endpoint_auth_method", "\"none\"", EntryError::Secret),
        ("resources", &unlisted, EntryError::Grant),
        ("resources", &admin, EntryError::Grant),
        ("resources", &blank, EntryError::Value),
        ("resources", &twice, EntryError::Value),
    ] {
        let clients = [native(), but(web(), member, value)];
        let got = read(&list(&clients, &[api()]))?;
        let member = if want == EntryError::Secret {
            "client_secret_sha256"
        } else {
            member
        };
        let want = Err(ClientsError::Client(1, at(member, want)));
        assert_eq!(got, want, "{member} {value}");
    }
    let bare = without(web(), "client_secret_sha256");
    assert_eq!(
        read(&list(&[bare], &[api()]))?,
        Err(ClientsError::Client(
            0,
            at("client_secret_sha256", EntryError::Secret)
        ))
    );
    let post = || {
        but(
            web(),
            "token_endpoint_auth_method",
            "\"client_secret_post\"",
        )
    };
    assert_eq!(read(&list(&[post()], &[api()]))?, Ok(()));
    assert_eq!(
        read(&list(&[without(post(), "client_secret_sha256")], &[api()]))?,
        Err(ClientsError::Client(
            0,
            at("client_secret_sha256", EntryError::Secret)
        ))
    );
    for member in ["pkce_optional", "preauthorized"] {
        let asked = |value: &str| read(&list(&[but(native(), member, value)], &[]));
        let want = ClientsError::Client(0, at(member, EntryError::Public));
        assert_eq!(asked("true")?, Err(want), "{member}");
        assert_eq!(asked("false")?, Ok(()), "{member}");
    }
    for (member, value, want) in [
        ("resource", "\"http://b.example.org\"", EntryError::Value),
        ("resource", &own, EntryError::Duplicate),
        ("resource", &api_id, EntryError::Duplicate),
        ("scope", "\"\"", EntryError::Value),
        (
            "access_token_signed_response_alg",
            "\"HS256\"",
            EntryError::Value,
        ),
    ] {
        let other = but(api(), "resource", "\"https://b.example.org\"");
        let resources = [api(), but(other, member, value)];
        let got = read(&list(&[web()], &resources))?;
        let want = Err(ClientsError::Resource(1, at(member, want)));
        assert_eq!(got, want, "{member} {value}");
    }
    Ok(())
}

#[test]
fn a_program_has_public_keys_of_its_own_and_a_service_of_the_list_or_is_refused() -> Check {
    let judged = |entry: Entry| read(&with_programs(&[web()], &[program()?, entry], &[api()]));
    let other = |id: &str| Ok::<_, String>(but(program()?, "client_id", &quoted(id)));
    let (ed, ec) = (key("EdDSA", &["d"])?, key("ES256", &["d"])?);
    let rsa = key("RS256", &["d", "p", "q", "dp", "dq", "qi"])?;
    let (private, nameless) = (key("EdDSA", &[])?, key("EdDSA", &["d", "kid"])?);
    assert_eq!(judged(other("reports")?)?, Ok(()));
    let two = but(other("reports")?, "jwks", &jwks(&[&ed, &ec]));
    assert_eq!(judged(two)?, Ok(()));

    for (member, value, want) in [
        ("client_id", quoted(""), EntryError::Value),
        ("client_id", quoted("nightly-notes"), EntryError::Duplicate),
        ("client_id", quoted("web"), EntryError::Duplicate),
        ("client_id", quoted(API), EntryError::Duplicate),
        ("client_id", quoted(ID), EntryError::Duplicate),
        ("jwks", jwks(&[]), EntryError::Value),
        ("jwks", jwks(&[&ed, &ed]), EntryError::Value),
        ("jwks", jwks(&[&nameless]), EntryError::Value),
        ("jwks", jwks(&[&rsa]), EntryError::Value),
        ("jwks", jwks(&[&private]), EntryError::Value),
        ("jwks", jwks(&[&ec, &private]), EntryError::Value),
        ("resources", grants(&[]), EntryError::Value),
        ("resources", grants(&[(ID, "read")]), EntryError::Grant),
        ("resources", grants(&[(API, "admin")]), EntryError::Grant),
    ] {
        let got = judged(but(other("reports")?, member, &value))?;
        let want = Err(ClientsError::Machine(1, at(member, want)));
        assert_eq!(got, want, "{member} {value}");
    }
    for entry in [
        without(program()?, "client_id"),
        without(program()?, "jwks"),
        without(program()?, "resources"),
        but(program()?, "groups", r#"["staff"]"#),
        but(program()?, "refresh", "true"),
        but(program()?, "jwks_uri", "\"https://a.example.org/keys\""),
    ] {
        let got = judged(entry)?;
        assert_eq!(got, Err(ClientsError::Malformed));
    }
    Ok(())
}

#[test]
fn a_member_about_what_an_application_is_told_is_judged() -> Check {
    let roles = |name: &str, group: &str| {
        format!(r#"{{"name":"{name}","roles":[{{"group":"{group}","value":"Editor"}}]}}"#)
    };
    let taken = roles("Email", "staff");
    let (unknown, long) = (roles("app_role", "Staff"), quoted(&"n".repeat(65)));
    let uri = "backchannel_logout_uri";
    let required = "backchannel_logout_session_required";
    for (member, value, want) in [
        ("client_name", long.as_str(), EntryError::Value),
        (uri, "\"https://127.0.0.1/bye\"", EntryError::Value),
        (required, "true", EntryError::Value),
        ("role_claim", &taken, EntryError::Value),
        ("role_claim", &unknown, EntryError::Value),
    ] {
        let got = read(&list(&[but(web(), member, value)], &[api()]))?;
        let want = Err(ClientsError::Client(0, at(member, want)));
        assert_eq!(got, want, "{member} {value}");
    }
    for device in ["true", "false"] {
        let entry = but(but(web(), "device_grant", device), required, "false");
        let entry = but(entry, "client_name", "\"Photos\"");
        assert_eq!(read(&list(&[entry], &[api()]))?, Ok(()));
        let entry = but(
            but(web(), uri, "\"https://web.example.org/bye\""),
            required,
            device,
        );
        assert_eq!(read(&list(&[entry], &[api()]))?, Ok(()));
    }
    Ok(())
}

#[test]
fn what_is_wrong_with_the_form_of_a_list_is_told_without_a_value() {
    let digest = "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ";
    let told = |entry: &Entry| misread(&list(std::slice::from_ref(entry), &[])).unwrap_or_default();
    let unknown = told(&but(web(), "group", &quoted(digest)));
    assert!(unknown.starts_with("unknown field `group`"), "{unknown}");
    let missing = told(&without(web(), "redirect_uris"));
    assert!(missing.starts_with("missing field `redirect_uris`"));
    let kind = told(&but(web(), "groups", &quoted(digest)));
    assert!(kind.contains("at line 1 column "), "{kind}");
    assert!(![unknown, kind].concat().contains(digest));
    assert_eq!(misread(&list(&[native()], &[])), None);
}

#[test]
fn a_text_that_is_no_list_is_refused() -> Check {
    let double = r#"{"clients":[],"clients":[]}"#.to_owned();
    for text in [
        String::new(),
        "[]".to_owned(),
        "{}".to_owned(),
        double,
        r#"{"clients":[],"programs":[]}"#.to_owned(),
        "[[]]".to_owned(),
        format!(
            r#"{{"clients":[{}]}}"#,
            by_position(&without(web(), "resources"))
        ),
        list(
            &[but(web(), "resources", &format!(r#"[["{API}","read"]]"#))],
            &[api()],
        ),
        format!(r#"{{"clients":[],"resources":[{}]}}"#, by_position(&api())),
        list(&[but(web(), "client_secret", "\"a text\"")], &[api()]),
        list(
            &[but(
                web(),
                "token_endpoint_auth_method",
                "\"client_secret_jwt\"",
            )],
            &[],
        ),
        list(&[but(native(), "client_name", "null")], &[]),
        list(&[but(native(), "role_claim", r#"["app_role",[]]"#)], &[]),
        list(
            &[but(
                native(),
                "token_endpoint_auth_method",
                r#"{"none":null}"#,
            )],
            &[],
        ),
        list(&[without(web(), "id_token_signed_response_alg")], &[]),
        list(&[but(web(), "refresh", "\"yes\"")], &[api()]),
        list(&[but(native(), "client_secret_sha256", "null")], &[]),
        list(&[but(native(), "groups", "null")], &[]),
        list(&[but(native(), "groups", "\"staff\"")], &[]),
        list(&[but(native(), "groups", r#"{"everybody":null}"#)], &[]),
        list(&[], &[without(api(), "access_token_signed_response_alg")]),
    ] {
        assert_eq!(read(&text)?, Err(ClientsError::Malformed), "{text}");
    }
    let clients = |count: usize| -> Vec<Entry> {
        (0..count)
            .map(|n| but(native(), "client_id", &quoted(&format!("c{n}"))))
            .collect()
    };
    assert_eq!(read(&list(&clients(MAX_LISTED - 1), &[api()]))?, Ok(()));
    assert_eq!(
        read(&list(&clients(MAX_LISTED), &[api()]))?,
        Err(ClientsError::TooLarge)
    );
    let full = with_programs(&clients(MAX_LISTED - 1), &[program()?], &[api()]);
    assert_eq!(read(&full)?, Err(ClientsError::TooLarge));
    let mut text = list(&[], &[]);
    text.push_str(&" ".repeat(MAX_LIST_BYTES - text.len()));
    assert_eq!(read(&text)?, Ok(()));
    text.push(' ');
    assert_eq!(read(&text)?, Err(ClientsError::TooLarge));
    Ok(())
}
