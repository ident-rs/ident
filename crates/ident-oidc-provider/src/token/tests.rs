use http::header::CONTENT_TYPE;
use http::{Method, Request};
use ident_base::{Digest, Row, Rows, Secret, SecretBytes, UnixTime, b64url_encode};
use ident_testkit::Same;

use super::{scope_text, verifier_matches};
use crate::client::{client_digest, client_key};
use crate::error::ErrorCode;
use crate::fixture::{
    CB, GENERATION, NOW, PAIR, Result, Rig, Shape, active, answered, resume, row, shape,
};
use crate::names::{ClientId, Scopes, Subject};
use crate::record::{AccessRecord, CodeRecord, ConsentRecord, Key, Record, Refresh, SpentRecord};
use crate::step::Step;
use crate::uri::RedirectUri;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const ID: &str = "pub";

fn code_text() -> String {
    b64url_encode(&[5; 32])
}

fn code_key() -> Key {
    Key::Code(Secret::<32>::new([5; 32]).digest())
}

fn client_id_key() -> Result<Key> {
    Ok(client_key(&ClientId::parse(ID)?))
}

fn rig() -> Result<Rig> {
    let mut rig = Rig::new()?;
    rig.client(ID, None, Refresh::Denied)?;
    Ok(rig)
}

fn request(set: &[(&str, &str)]) -> Result<Request<Vec<u8>>> {
    let code = code_text();
    let mut params = vec![
        ("grant_type", "authorization_code"),
        ("client_id", ID),
        ("code", code.as_str()),
        ("redirect_uri", CB),
        ("code_verifier", VERIFIER),
    ];
    params.retain(|(n, _)| !set.iter().any(|(s, _)| s == n));
    params.extend_from_slice(set);
    let body = params
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    Ok(Request::builder()
        .method(Method::POST)
        .uri("https://op.example/token")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.into_bytes())?)
}

fn live(expires: u64) -> Result<CodeRecord> {
    Ok(CodeRecord {
        client: client_digest(&ClientId::parse(ID)?),
        redirect_uri: RedirectUri::parse(CB)?,
        challenge: Some(Digest::from_b64url(PAIR)?),
        nonce: None,
        sub: Subject::parse("alice")?,
        auth_time: NOW,
        generation: GENERATION,
        session: None,
        scopes: Scopes::parse("openid")?,
        resource: None,
        offline: false,
        expires: UnixTime::new(expires),
    })
}

fn rows(client: Option<&Row<Record>>, code: Option<&Row<Record>>) -> Result<Rows<Key, Record>> {
    let mut rows = Rows::new();
    rows.insert(client_id_key()?, client.cloned());
    rows.insert(code_key(), code.cloned());
    Ok(rows)
}

fn decide(rig: &Rig, rows: Rows<Key, Record>) -> Result<Step> {
    resume(rig.provider.token(&request(&[])?, NOW), rows, &mut Same(7))
}

fn error(code: ErrorCode) -> Shape {
    shape(&code.response())
}

fn spent(client: Digest, access: Digest) -> Row<Record> {
    row(Record::CodeSpent(SpentRecord {
        client,
        access: Some(access),
        successor: None,
        expires: NOW.saturating_add(10),
    }))
}

#[test]
fn a_code_is_signed_for_before_its_expiry_and_refused_at_it() -> Result {
    let rig = rig()?;
    let client = rig.client_row(ID)?;
    for (expires, signed) in [
        (NOW.secs() + 1, true),
        (NOW.secs(), false),
        (NOW.secs() - 1, false),
    ] {
        let code = row(Record::Code(live(expires)?));
        let step = decide(&rig, rows(Some(&client), Some(&code))?)?;
        if signed {
            let Step::Subject(wait) = step else {
                return Err(format!("not a subject wait: {step:?}").into());
            };
            assert_eq!(wait.subject(), &Subject::parse("alice")?);
            let step = wait.resume(Some(active()?));
            assert!(matches!(step, Step::Sign(_)), "{step:?}");
        } else {
            assert_eq!(answered(step)?, error(ErrorCode::InvalidGrant), "{expires}");
        }
    }
    Ok(())
}

#[test]
fn a_row_that_is_absent_corrupt_unloaded_or_of_another_kind_is_what_the_endpoint_says() -> Result {
    let rig = rig()?;
    let client = rig.client_row(ID)?;
    let code = row(Record::Code(live(NOW.secs() + 10)?));
    let other = row(Record::Consent(ConsentRecord {
        owner: Digest::from_bytes([1; 32]),
        scopes: Scopes::parse("openid")?,
        offline: false,
        expires: NOW,
    }));
    let with_client = |bad: &dyn Fn(&mut Rows<Key, Record>, Key)| -> Result<Step> {
        let mut rows = Rows::new();
        rows.insert(code_key(), Some(code.clone()));
        bad(&mut rows, client_id_key()?);
        decide(&rig, rows)
    };
    let with_code = |bad: &dyn Fn(&mut Rows<Key, Record>, Key)| -> Result<Step> {
        let mut rows = Rows::new();
        rows.insert(client_id_key()?, Some(client.clone()));
        bad(&mut rows, code_key());
        decide(&rig, rows)
    };
    let absent = |rows: &mut Rows<Key, Record>, key: Key| {
        rows.insert(key, None);
    };
    let corrupt = |rows: &mut Rows<Key, Record>, key: Key| {
        rows.corrupt(key);
    };
    let wrong = |rows: &mut Rows<Key, Record>, key: Key| {
        rows.insert(key, Some(other.clone()));
    };
    let unloaded = |_: &mut Rows<Key, Record>, _: Key| {};
    for (name, step, want) in [
        (
            "client absent",
            with_client(&absent)?,
            ErrorCode::InvalidClient,
        ),
        (
            "client corrupt",
            with_client(&corrupt)?,
            ErrorCode::ServerError,
        ),
        (
            "client of another kind",
            with_client(&wrong)?,
            ErrorCode::ServerError,
        ),
        (
            "client unloaded",
            with_client(&unloaded)?,
            ErrorCode::ServerError,
        ),
        ("code absent", with_code(&absent)?, ErrorCode::InvalidGrant),
        ("code corrupt", with_code(&corrupt)?, ErrorCode::ServerError),
        (
            "code of another kind",
            with_code(&wrong)?,
            ErrorCode::ServerError,
        ),
        (
            "code unloaded",
            with_code(&unloaded)?,
            ErrorCode::ServerError,
        ),
    ] {
        assert_eq!(answered(step)?, error(want), "{name}");
    }
    Ok(())
}

#[test]
fn a_code_that_cannot_have_been_issued_is_not_loaded_and_is_invalid_grant_once_the_client_is_known()
-> Result {
    let rig = rig()?;
    let Step::Load(load) = rig.provider.token(&request(&[])?, NOW) else {
        return Err("not a load".into());
    };
    assert_eq!(load.keys(), [client_id_key()?, code_key()]);
    for code in ["x".repeat(43), "short".to_owned()] {
        let Step::Load(load) = rig.provider.token(&request(&[("code", &code)])?, NOW) else {
            return Err("not a load".into());
        };
        assert_eq!(load.keys(), [client_id_key()?], "{code}");
        let mut rows = Rows::new();
        rows.insert(client_id_key()?, Some(rig.client_row(ID)?));
        assert_eq!(
            answered(load.resume(rows, &mut Same(7)))?,
            error(ErrorCode::InvalidGrant),
            "{code}"
        );
    }
    Ok(())
}

#[test]
fn a_spent_code_of_this_client_asks_for_its_access_token_and_another_clients_does_not() -> Result {
    let rig = rig()?;
    let client = rig.client_row(ID)?;
    let access = Digest::from_bytes([9; 32]);
    let own = spent(client_digest(&ClientId::parse(ID)?), access);
    let step = decide(&rig, rows(Some(&client), Some(&own))?)?;
    let Step::Load(revoke) = step else {
        return Err(format!("not a load: {step:?}").into());
    };
    assert_eq!(
        revoke.keys(),
        [client_id_key()?, code_key(), Key::Access(access)]
    );
    let stranger = spent(Digest::from_bytes([1; 32]), access);
    let step = decide(&rig, rows(Some(&client), Some(&stranger))?)?;
    assert_eq!(answered(step)?, error(ErrorCode::InvalidGrant));
    Ok(())
}

#[test]
fn a_revocation_deletes_the_access_row_it_read_and_guards_what_it_decided_on() -> Result {
    let rig = rig()?;
    let client = rig.client_row(ID)?;
    let access = Digest::from_bytes([9; 32]);
    let own = spent(client_digest(&ClientId::parse(ID)?), access);
    let token = row(Record::Access(AccessRecord {
        client: client_digest(&ClientId::parse(ID)?),
        owner: client_digest(&ClientId::parse(ID)?),
        sub: Subject::parse("alice")?,
        scopes: Scopes::parse("openid")?,
        profile: crate::fixture::profile()?,
        expires: NOW.saturating_add(10),
    }));
    let revoke = |fill: &dyn Fn(&mut Rows<Key, Record>) -> Result| -> Result<Step> {
        let asked = decide(&rig, rows(Some(&client), Some(&own))?)?;
        let mut rows = Rows::new();
        fill(&mut rows)?;
        resume(asked, rows, &mut Same(7))
    };
    let both = |rows: &mut Rows<Key, Record>| -> Result {
        rows.insert(client_id_key()?, Some(client.clone()));
        rows.insert(code_key(), Some(own.clone()));
        Ok(())
    };
    let step = revoke(&|rows| {
        both(rows)?;
        rows.insert(Key::Access(access), Some(token.clone()));
        Ok(())
    })?;
    let Step::Commit(commit) = step else {
        return Err(format!("not a commit: {step:?}").into());
    };
    assert_eq!(
        commit.effect().deletes().collect::<Vec<_>>(),
        [&Key::Access(access)]
    );
    assert_eq!(commit.effect().guards().count(), 3);
    let step = revoke(&|rows| {
        both(rows)?;
        rows.insert(Key::Access(access), None);
        Ok(())
    })?;
    let Step::Commit(commit) = step else {
        return Err("an absent access row is guarded absent".into());
    };
    assert_eq!(commit.effect().deletes().count(), 0);
    assert_eq!(commit.effect().guards().count(), 3);
    let corrupt = revoke(&|rows| {
        both(rows)?;
        rows.corrupt(Key::Access(access));
        Ok(())
    })?;
    assert_eq!(answered(corrupt)?, error(ErrorCode::ServerError));
    assert_eq!(answered(revoke(&both)?)?, error(ErrorCode::ServerError));
    let no_client = revoke(&|rows| {
        rows.insert(client_id_key()?, None);
        rows.insert(code_key(), Some(own.clone()));
        rows.insert(Key::Access(access), Some(token.clone()));
        Ok(())
    })?;
    assert_eq!(answered(no_client)?, error(ErrorCode::InvalidGrant));
    let no_code = revoke(&|rows| {
        rows.insert(client_id_key()?, Some(client.clone()));
        rows.insert(code_key(), None);
        rows.insert(Key::Access(access), Some(token.clone()));
        Ok(())
    })?;
    assert_eq!(answered(no_code)?, error(ErrorCode::InvalidGrant));
    Ok(())
}

#[test]
fn a_verifier_is_checked_in_length_alphabet_and_digest() {
    let challenge = |v: &str| SecretBytes::new(v.as_bytes().to_vec()).digest();
    let at = |n: usize| "a".repeat(n);
    for (verifier, holds) in [
        (at(42), false),
        (at(43), true),
        (at(128), true),
        (at(129), false),
        (format!("{}~", at(42)), true),
        (format!("{}-", at(42)), true),
        (format!("{}.", at(42)), true),
        (format!("{}_", at(42)), true),
        (format!("{}=", at(42)), false),
        (format!("{} ", at(42)), false),
        (format!("{}/", at(42)), false),
        (format!("{}\u{e9}", at(41)), false),
    ] {
        assert_eq!(
            verifier_matches(&challenge(&verifier), &verifier),
            holds,
            "{verifier}"
        );
    }
    assert!(!verifier_matches(&challenge(&at(43)), &at(44)));
}

#[test]
fn the_scope_text_is_the_scopes_in_order_one_space_apart() -> Result {
    assert_eq!(
        scope_text(&Scopes::parse("profile openid email")?),
        "email openid profile"
    );
    assert_eq!(scope_text(&Scopes::parse("openid")?), "openid");
    Ok(())
}
