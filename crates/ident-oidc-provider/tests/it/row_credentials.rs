use crate::assertion_rig;
use crate::common;
use crate::jwt_rig;
use crate::token_rig;

use assertion_rig::{MACHINE, TYPE, assertion, public, spent_key};
use common::rig::{CLIENT, ISSUER, NOW};
use common::{Held, Result, es_pair, provider_with, rsa_pair};
use http::Request;
use ident_base::{Effect, Store, b64url_decode};
use ident_oidc_provider::{
    Client, ClientId, ClientKeys, ConsentPolicy, Key, MachineRegistration, Outcome, Record,
    ResourceGrant, ResourceId, Scopes, Step, TokenAlg, register,
};
use ident_testkit::{Decide, race, seeded};
use jwt_rig::{API, BOUND, Bound, MCP, es_access_published_now, named, parts, resource_key};
use token_rig::{
    PUBLIC, basic, commit_on, committing, digest_of, error_of, guards, headers, pairs, refused,
    request, settle_on,
};

const ODD: &str = "https://odd.example";

fn rig(alg: TokenAlg) -> Result<Bound> {
    let mut b = Bound::new(alg, ConsentPolicy::Preauthorized)?;
    let grant = |id: &str, scopes: &str| -> Result<ResourceGrant> {
        Ok(ResourceGrant::new(
            ResourceId::parse(id)?,
            Scopes::parse(scopes)?,
        ))
    };
    let machine = MachineRegistration::new(
        ClientId::parse(MACHINE)?,
        ClientKeys::new(vec![public("ES256", &[])?])?,
        vec![grant(API, "admin openid read write")?, grant(ODD, "read")?],
    )?;
    let effect = register(Client::machine(machine), &mut b.f.rig.entropy);
    b.apply(&effect)?;
    Ok(b)
}

fn asking(jti: &str, more: &[(&str, &str)]) -> Result<Request<Vec<u8>>> {
    let text = assertion(jti, &[])?;
    let mut params = vec![
        ("grant_type", "client_credentials"),
        ("client_assertion_type", TYPE),
        ("client_assertion", &text),
    ];
    params.extend_from_slice(more);
    request(None, &params)
}

fn assert_spent(b: &mut Bound, jti: &str, more: &[(&str, &str)], error: &str) -> Result {
    let mut before = b.f.rows(NOW);
    let answer = b.f.exchange(&asking(jti, more)?, NOW)?;
    assert_eq!(error_of(&answer), refused(400, error), "{more:?}");
    let mut after = b.f.rows(NOW);
    let key = spent_key(MACHINE, jti);
    assert!(after.remove(&key).is_some(), "{more:?}");
    before.remove(&key);
    assert_eq!(after, before, "{more:?}");
    Ok(())
}

fn assert_unwritten(b: &mut Bound, request: &Request<Vec<u8>>, status: u16, error: &str) -> Result {
    let before = b.f.rows(NOW);
    let answer = b.f.exchange(request, NOW)?;
    assert_eq!(error_of(&answer), refused(status, error));
    assert_eq!(b.f.rows(NOW), before, "{error}");
    Ok(())
}

#[test]
fn a_machine_client_gets_a_token_of_its_own_and_nothing_else() -> Result {
    for (alg, name, pair) in [
        (TokenAlg::Rs256, "RS256", rsa_pair()?),
        (TokenAlg::Es256, "ES256", es_pair()?),
    ] {
        let mut b = rig(alg)?;
        let mut before = b.f.rows(NOW);
        let answer = b.f.exchange(&asking("j-1", &[("resource", API)])?, NOW)?;
        let answered = String::from_utf8(answer.body().clone())?;
        assert_eq!(answer.status(), 200, "{answered}");
        assert_eq!(
            headers(&answer),
            pairs(&[
                ("cache-control", "no-store"),
                ("content-type", "application/json"),
                ("pragma", "no-cache"),
            ])
        );
        let token = answered
            .strip_prefix(r#"{"access_token":""#)
            .and_then(|rest| rest.split('"').next())
            .ok_or("no access token")?;
        assert_eq!(
            answered,
            format!(
                r#"{{"access_token":"{token}","token_type":"Bearer","expires_in":240,"scope":"read write"}}"#
            )
        );
        let (header, payload) = parts(token)?;
        assert_eq!(
            header,
            format!(
                r#"{{"alg":"{name}","kid":"{}","typ":"at+jwt"}}"#,
                pair.kid.as_str()
            )
        );
        let jti = named(token)?.jti;
        assert_eq!(b64url_decode(&jti)?.len(), 32);
        assert_eq!(
            payload,
            format!(
                r#"{{"iss":"{ISSUER}","sub":"{MACHINE}","aud":"{API}","exp":1700000240,"iat":1700000000,"jti":"{jti}","client_id":"{MACHINE}","scope":"read write"}}"#
            )
        );
        let mut after = b.f.rows(NOW);
        let spent = after.remove(&spent_key(MACHINE, "j-1"));
        assert!(matches!(spent, Some(Record::Assertion(_))));
        before.remove(&spent_key(MACHINE, "j-1"));
        assert_eq!(after, before, "the token has no row");
    }
    Ok(())
}

#[test]
fn the_scope_is_within_the_grant_and_the_resource_and_the_whole_grant_when_absent() -> Result {
    let mut b = rig(TokenAlg::Rs256)?;
    for (jti, sent, want) in [
        ("whole", None, "read write"),
        ("no-value", Some(""), "read write"),
        ("one", Some("read"), "read"),
        ("sorted", Some("write read"), "read write"),
        ("own", Some("openid read"), "read"),
    ] {
        let mut more = vec![("resource", API)];
        more.extend(sent.map(|scope| ("scope", scope)));
        let answer = b.f.exchange(&asking(jti, &more)?, NOW)?;
        let text = String::from_utf8(answer.body().clone())?;
        assert_eq!(answer.status(), 200, "{jti}: {text}");
        assert!(text.ends_with(&format!(r#","scope":"{want}"}}"#)), "{text}");
        let token = text.split('"').nth(3).ok_or("no access token")?;
        assert_eq!(named(token)?.scope, want, "{jti}");
    }
    for (jti, sent) in [
        ("not-the-resources", "admin"),
        ("not-the-grants", "list"),
        ("one-too-many", "read admin"),
        ("the-providers-own", "openid"),
        ("malformed", "read  write"),
    ] {
        let more = [("resource", API), ("scope", sent)];
        assert_spent(&mut b, jti, &more, "invalid_scope")?;
    }
    Ok(())
}

#[test]
fn a_request_names_one_resource_that_the_client_holds_a_grant_for() -> Result {
    let mut b = rig(TokenAlg::Rs256)?;
    let scope = ("scope", "read");
    for (jti, more) in [
        ("none", vec![scope]),
        ("empty", vec![scope, ("resource", "")]),
        ("not-granted", vec![scope, ("resource", MCP)]),
        ("not-registered", vec![scope, ("resource", ODD)]),
        ("malformed", vec![scope, ("resource", "api")]),
        ("two", vec![scope, ("resource", API), ("resource", ODD)]),
    ] {
        assert_spent(&mut b, jti, &more, "invalid_target")?;
    }
    Ok(())
}

#[test]
fn a_resource_row_that_cannot_be_read_is_server_error_and_spends_nothing() -> Result {
    let mut b = rig(TokenAlg::Rs256)?;
    let client = b.f.rows(NOW).remove(&Key::Client(digest_of(BOUND)));
    let effect = Effect::builder(&mut b.f.rig.entropy)
        .create(resource_key(ODD), client.ok_or("no client")?, None)
        .build()
        .map_err(|e| format!("{e:?}"))?;
    b.apply(&effect)?;
    let sent = asking("j-1", &[("resource", ODD)])?;
    assert_unwritten(&mut b, &sent, 500, "server_error")
}

#[test]
fn any_other_client_is_unauthorized_once_it_is_authenticated() -> Result {
    let mut b = rig(TokenAlg::Rs256)?;
    let secret = basic(BOUND, &b.secret);
    let wrong = basic(BOUND, "wrong");
    let machine = basic(MACHINE, "none");
    let grant = ("grant_type", "client_credentials");
    let resource = ("resource", API);
    for (auth, id, status, error) in [
        (Some(&secret), None, 400, "unauthorized_client"),
        (None, Some(PUBLIC), 400, "unauthorized_client"),
        (Some(&wrong), None, 401, "invalid_client"),
        (None, Some(CLIENT), 401, "invalid_client"),
        (None, Some("nobody"), 401, "invalid_client"),
        (None, Some(MACHINE), 401, "invalid_client"),
        (Some(&machine), None, 401, "invalid_client"),
    ] {
        let mut params = vec![grant, resource];
        params.extend(id.map(|id| ("client_id", id)));
        let sent = request(auth.map(String::as_str), &params)?;
        assert_unwritten(&mut b, &sent, status, error)?;
    }
    let twice = asking("j-1", &[resource, ("scope", "read"), ("scope", "read")])?;
    assert_unwritten(&mut b, &twice, 400, "invalid_request")
}

fn settled(scopes: &str) -> Result<Step> {
    let mut b = rig(TokenAlg::Rs256)?;
    let sent = asking("j-1", &[("resource", API)])?;
    let mut entropy = seeded(5);
    let rig = &mut b.f.rig;
    let load = settle_on(&rig.provider, &mut rig.store, &sent, NOW, &mut entropy)?;
    b.rescope(scopes)?;
    let rows = b.f.rig.store.load(load.keys(), NOW);
    Ok(load.resume(rows.map_err(|e| format!("{e:?}"))?, &mut entropy))
}

#[test]
fn the_request_is_decided_again_on_the_rows_as_they_are_after_the_signature() -> Result {
    let client = (Key::Client(digest_of(MACHINE)), "unchanged");
    let assertion = (spent_key(MACHINE, "j-1"), "absent");
    let guarded = |commit| {
        let mut want = vec![client, (resource_key(API), "unchanged"), assertion];
        want.sort();
        assert_eq!(guards(commit), want);
    };
    let Step::Commit(commit) = settled("more read write")? else {
        return Err("not a commit".into());
    };
    guarded(&commit);
    let Step::Done(Outcome::Respond(answer)) = settled("read")? else {
        return Err("not an answer".into());
    };
    assert_eq!(error_of(&answer), refused(500, "server_error"));
    let Step::Commit(commit) = settled("list")? else {
        return Err("not a commit".into());
    };
    let mut want = vec![client, assertion];
    want.sort();
    assert_eq!(guards(&commit), want, "a refusal spends the assertion");
    Ok(())
}

#[test]
fn a_resource_whose_algorithm_no_key_signs_yet_is_server_error() -> Result {
    let mut b = rig(TokenAlg::Es256)?;
    b.f.rig.provider = provider_with(ISSUER, es_access_published_now()?)?;
    let sent = asking("j-1", &[("resource", API)])?;
    assert_unwritten(&mut b, &sent, 500, "server_error")
}

#[test]
fn one_assertion_gets_one_token() -> Result {
    let mut b = rig(TokenAlg::Rs256)?;
    let sent = asking("j-1", &[("resource", API)])?;
    let other = asking("j-2", &[("resource", API)])?;
    let (one, again, apart) = (
        committing(&b.f.rig.provider, &sent, NOW),
        committing(&b.f.rig.provider, &sent, NOW),
        committing(&b.f.rig.provider, &other, NOW),
    );
    let twice: [Decide<'_, Key, Record, Held>; 2] = [one.as_ref(), again.as_ref()];
    assert_eq!(
        race(&b.f.rig.store, &twice, NOW),
        2,
        "in each of the two orders the second use fails"
    );
    let two: [Decide<'_, Key, Record, Held>; 2] = [one.as_ref(), apart.as_ref()];
    assert_eq!(race(&b.f.rig.store, &two, NOW), 0);
    drop((one, again, apart));

    let lost = {
        let rig = &mut b.f.rig;
        commit_on(&rig.provider, &mut rig.store, &sent, NOW, &mut rig.entropy)?
    };
    assert_eq!(b.f.exchange(&sent, NOW)?.status(), 200);
    let applied = b.f.rig.store.apply(lost.effect(), NOW);
    let step = lost.resume(applied.map_err(|e| format!("{e:?}"))?);
    assert!(matches!(step, Step::Load(_)), "a conflict loads again");
    let answer = common::rig::response(b.f.rig.run(step, NOW)?)?;
    assert_eq!(error_of(&answer), refused(401, "invalid_client"));
    assert_unwritten(&mut b, &sent, 401, "invalid_client")
}
