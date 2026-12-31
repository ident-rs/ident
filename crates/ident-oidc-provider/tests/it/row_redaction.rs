use crate::common;

use common::{Result, a2_pair, es_pair, golden, modulus, provider, rsa_pair};

#[test]
fn provider_debug_is_exactly_this() -> Result {
    let p = provider("https://op.example")?;
    let (a, r, e) = (a2_pair()?.kid, rsa_pair()?.kid, es_pair()?.kid);
    let want = format!(
        r#"Provider {{ issuer: "https://op.example", keys: SigningKeys {{ kids: ["{}", "{}", "{}"], .. }}, lifetimes: Lifetimes {{ code: 60, access_token: 3600, id_token: 600, ticket: 300, refresh: 86400, machine_token: 240, device_code: 900 }}, .. }}"#,
        a.as_str(),
        r.as_str(),
        e.as_str()
    );
    assert_eq!(format!("{p:?}"), want);
    assert!(!format!("{p:#?}").contains(&modulus()));
    Ok(())
}

fn decoded(name: &str) -> Result<ident_oidc_provider::Record> {
    Ok(ident_oidc_provider::Record::decode(&golden(name)?)?)
}

#[test]
fn a_ticket_debug_holds_no_state_nonce_hint_or_subject() -> Result {
    let text = format!("{:?}", decoded("ticket-login-required")?);
    let want = r#"Ticket(TicketRecord { stage: Login(Required), request: Request { client: ClientId("c1"), redirect_uri: RedirectUri("https://app.example/cb"), scopes: Scopes({Scope("email"), Scope("openid")}), resource: None, state: true, nonce: true, challenge: true, max_age: Some(300), hint: true, login_hint: true, force_consent: true }, authn: true, issued: UnixTime(1699999000), expires: UnixTime(1700000600), .. })"#;
    assert_eq!(text, want);
    for value in ["xyz", "n1", "a@example.com", "user-1"] {
        assert!(!text.contains(value), "{value}");
    }
    Ok(())
}

#[test]
fn a_code_debug_holds_no_nonce_challenge_or_subject() -> Result {
    let text = format!("{:?}", decoded("code")?);
    let want = r#"Code(CodeRecord { client: Digest(000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f), redirect_uri: RedirectUri("https://app.example/cb"), challenge: true, nonce: true, scopes: Scopes({Scope("email"), Scope("openid")}), offline: true, expires: UnixTime(1700000600), .. })"#;
    assert_eq!(text, want);
    for value in ["n-0S6_WzA2Mj", "user-1", "a0a1a2a3"] {
        assert!(!text.contains(value), "{value}");
    }
    Ok(())
}

#[test]
fn a_browser_and_a_claim_show_when_and_whether_and_never_who() -> Result {
    let claim = common::rig::claim(Some(("alice", 1_699_999_990)))?.ok_or("claim")?;
    assert_eq!(
        format!("{claim:?}"),
        "AuthnClaim { auth_time: UnixTime(1699999990), .. }"
    );
    let browser = common::rig::browser(Some(("alice", 1_699_999_990)))?;
    assert_eq!(format!("{browser:?}"), "Browser { authn: true, .. }");
    assert_eq!(
        format!("{:?}", common::rig::other_browser()),
        "Browser { authn: false, .. }"
    );
    Ok(())
}
