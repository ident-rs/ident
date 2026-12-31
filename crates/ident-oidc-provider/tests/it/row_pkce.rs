use crate::common;

use common::Result;
use common::rig::{CB, CLIENT, NOW, Rig, browser, challenge, error, query, redirect};
use ident_oidc_provider::{ConsentPolicy, Outcome, Pkce, Refresh};

fn rig() -> Result<Rig> {
    let mut rig = Rig::new()?;
    for (id, pkce) in [(CLIENT, Pkce::Required), ("lenient", Pkce::IfSent)] {
        rig.confidential(
            id,
            &[CB],
            pkce,
            ConsentPolicy::Preauthorized,
            Refresh::Denied,
        )?;
    }
    rig.public("pub", &[CB])?;
    Ok(rig)
}

fn code(rig: &mut Rig, q: &str) -> Result<()> {
    let b = browser(Some(("alice", 1_699_999_990)))?;
    let r = redirect(rig.get(q, &b, NOW)?)?;
    assert_eq!(
        (r.status, r.names()),
        (302, vec!["code", "state", "iss"]),
        "{q}"
    );
    Ok(())
}

fn invalid(rig: &mut Rig, q: &str) -> Result<()> {
    let outcome = rig.get(q, &browser(None)?, NOW)?;
    assert_eq!(error(outcome, Some("xyz"))?, "invalid_request", "{q}");
    Ok(())
}

#[test]
fn the_rfc_7636_pair_is_accepted_by_every_client_kind() -> Result {
    let mut rig = rig()?;
    for client in [CLIENT, "lenient"] {
        code(&mut rig, &query(&[("client_id", client)], &[])?)?;
    }
    let b = browser(Some(("alice", 1_699_999_990)))?;
    let outcome = rig.get(&query(&[("client_id", "pub")], &[])?, &b, NOW)?;
    assert!(matches!(outcome, Outcome::NeedConsent(_)), "{outcome:?}");
    Ok(())
}

#[test]
fn only_s256_and_only_a_43_character_challenge_pass() -> Result {
    let mut rig = rig()?;
    let good = challenge();
    let short = &good[..42];
    let long = format!("{good}A");
    let slash = good.replace('-', "/");
    let plus = good.replace('-', "+");
    let padded = format!("{short}=");
    let noncanonical = format!("{}N", &good[..42]);
    for client in [CLIENT, "lenient", "pub"] {
        let with = |set: &[(&str, &str)]| query(&[&[("client_id", client)], set].concat(), &[]);
        for set in [
            vec![("code_challenge_method", "plain")],
            vec![("code_challenge_method", "s256")],
            vec![("code_challenge_method", "S512")],
            vec![("code_challenge_method", "S256 ")],
            vec![("code_challenge", short)],
            vec![("code_challenge", long.as_str())],
            vec![("code_challenge", slash.as_str())],
            vec![("code_challenge", plus.as_str())],
            vec![("code_challenge", padded.as_str())],
            vec![("code_challenge", noncanonical.as_str())],
            vec![("code_challenge", "plain-verifier-is-not-a-hash-of-anything")],
        ] {
            invalid(&mut rig, &with(&set)?)?;
        }
        let q = query(&[("client_id", client)], &["code_challenge_method"])?;
        invalid(&mut rig, &q)?;
        let q = query(&[("client_id", client)], &["code_challenge"])?;
        if client == "lenient" {
            invalid(&mut rig, &q)?;
        }
    }
    Ok(())
}

#[test]
fn a_challenge_is_required_of_every_client_but_a_lenient_confidential_one() -> Result {
    let mut rig = rig()?;
    let none = |client| {
        query(
            &[("client_id", client)],
            &["code_challenge", "code_challenge_method"],
        )
    };
    invalid(&mut rig, &none(CLIENT)?)?;
    invalid(&mut rig, &none("pub")?)?;
    code(&mut rig, &none("lenient")?)?;
    Ok(())
}
