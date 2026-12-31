use crate::assertion_rig;
use crate::common;
use crate::token_rig;

use assertion_rig::{ALGS, MACHINE, fixture, public, registration};
use common::Result;
use common::rig::{NOW, browser};
use ident_base::Failure;
use ident_oidc_provider::{
    Client, ClientId, ClientKeys, ErrorKind, Key, MAX_RESOURCE_GRANTS, MachineRegistration,
    Outcome, ResourceGrant, ResourceId, Scopes,
};
use token_rig::{Fixture, digest_of};

fn grant(id: &str) -> Result<ResourceGrant> {
    Ok(ResourceGrant::new(
        ResourceId::parse(id)?,
        Scopes::parse("read")?,
    ))
}

fn with_grants(ids: &[&str]) -> Result<core::result::Result<MachineRegistration, ErrorKind>> {
    let grants = ids.iter().map(|id| grant(id)).collect::<Result<_>>()?;
    let keys = ClientKeys::new(vec![public("EdDSA", &[])?])?;
    let made = MachineRegistration::new(ClientId::parse(MACHINE)?, keys, grants);
    Ok(made.map_err(|e| e.kind()))
}

#[test]
fn a_machine_client_is_its_keys_and_its_grants() -> Result {
    let ids = [
        "https://a.example",
        "https://b.example",
        "https://c.example",
    ];
    let (full, _) = ids.split_at(MAX_RESOURCE_GRANTS);
    assert_eq!(with_grants(full)?.err(), None);
    assert_eq!(with_grants(&ids)?.err(), Some(ErrorKind::TooLarge));
    assert_eq!(
        with_grants(&["https://a.example", "https://a.example"])?.err(),
        Some(ErrorKind::Duplicate)
    );
    Ok(())
}

#[test]
fn a_machine_clients_row_holds_no_secret_and_no_redirect_uri() -> Result {
    let f = fixture()?;
    let rows = f.rows(NOW);
    let row = rows
        .get(&Key::Client(digest_of(MACHINE)))
        .ok_or("the machine client is registered")?
        .encode();
    // version, kind, secret, PKCE, refresh, device grant, fresh login, consent, ES256, bearer, three keys, ES256
    assert_eq!(
        row.get(..12),
        Some(&[1, 2, 0, 0, 0, 0, 0, 0, 1, 0, 3, 1][..])
    );
    let mut end = vec![0, 1];
    end.extend(token_rig::text("https://api.example/v1"));
    end.push(1);
    end.extend(token_rig::text("read"));
    end.extend([0, 0, 0, 0]);
    assert!(
        row.ends_with(&end),
        "entered by nobody, the one grant, and no name, logout address, role claim or incarnation"
    );
    let holds = |tag: u8, kid: &str| {
        let mut key = vec![tag];
        key.extend(token_rig::text(kid));
        row.windows(key.len()).any(|w| w == key)
    };
    assert!(
        [1, 4, 3]
            .iter()
            .zip(ALGS)
            .all(|(tag, kid)| holds(*tag, kid))
    );
    Ok(())
}

#[test]
fn a_machine_client_has_no_authorization_request() -> Result {
    let mut f: Fixture = fixture()?;
    let query = format!(
        "response_type=code&client_id={MACHINE}&scope=openid&redirect_uri=https%3A%2F%2Fapp.example%2Fcb"
    );
    let outcome = f.rig.get(&query, &browser(None)?, NOW)?;
    let Outcome::Respond(answer) = outcome else {
        return Err(format!("not a response: {outcome:?}").into());
    };
    assert_eq!(answer.status(), 400);
    assert!(answer.headers().get("location").is_none());
    Ok(())
}

#[test]
fn a_machine_client_registers_once() -> Result {
    let mut f = fixture()?;
    let effect =
        ident_oidc_provider::register(Client::machine(registration(MACHINE)?), &mut f.rig.entropy);
    let applied = ident_base::Store::apply(&mut f.rig.store, &effect, NOW);
    assert_eq!(
        applied
            .map_err(|e| format!("{e:?}"))?
            .err()
            .map(|c| c.failures().to_vec()),
        Some(vec![(Key::Client(digest_of(MACHINE)), Failure::Present)])
    );
    Ok(())
}
