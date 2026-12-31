use crate::common;
use crate::token_rig;

use common::Result;
use common::rig::{CB, CLIENT, NOW, registration};
use ident_base::Digest;
use ident_oidc_provider::{Client, ConsentPolicy, Key, Pkce, Record, Refresh, register};
use ident_testkit::Counting;
use token_rig::{Fixture, error_of, redemption_with, secret_digest, shape, spent_bytes, tokens};

const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
/// computed outside this crate
const DIGEST: &str = "6oZqdX5MOLq_qBJ8vppAnT4fk6AP8UiP9zX8-Rev_9A";
const DIGEST_HEX: &str = "ea866a757e4c38babfa8127cbe9a409d3e1f93a00ff1488ff735fcf917afffd0";
const DECLARED: &str = "declared";

fn digest() -> Result<Digest> {
    Digest::from_b64url(DIGEST).map_err(|e| format!("{e:?}").into())
}

fn stored(client: Client) -> Result<(Key, Record)> {
    let effect = register(client, &mut Counting);
    let [(key, record, None)] = effect.puts().collect::<Vec<_>>()[..] else {
        return Err("not one put without an expiry".into());
    };
    Ok((*key, record.clone()))
}

#[test]
fn a_digest_registers_the_record_that_its_secret_registers() -> Result {
    for (pkce, consent, pkce_tag, consent_tag) in [
        (Pkce::Required, ConsentPolicy::Ask, 0, 0),
        (Pkce::Required, ConsentPolicy::Preauthorized, 0, 1),
        (Pkce::IfSent, ConsentPolicy::Ask, 1, 0),
        (Pkce::IfSent, ConsentPolicy::Preauthorized, 1, 1),
    ] {
        let of = |id| registration(id, &[CB], Refresh::Allowed);
        let (drawn, secret) = Client::confidential(of(DECLARED)?, pkce, consent, &mut Counting);
        assert_eq!(secret.to_text(), SECRET);
        let (key, record) = stored(Client::confidential_from_digest(
            of(DECLARED)?,
            pkce,
            consent,
            digest()?,
        ))?;
        assert_eq!(
            (key, record.clone()),
            stored(drawn)?,
            "{pkce:?} {consent:?}"
        );
        let mut want = vec![1, 2, 1];
        want.extend_from_slice(digest()?.as_bytes());
        want.extend([pkce_tag, 1, 0, 0, consent_tag, 2, 0, 0, 1, 0, 22]);
        want.extend_from_slice(CB.as_bytes());
        want.extend([0, 2, 0, 0, 0, 0, 0]);
        assert_eq!(record.encode(), want, "{pkce:?} {consent:?}");
    }
    Ok(())
}

fn declare(f: &mut Fixture) -> Result {
    let client = Client::confidential_from_digest(
        registration(DECLARED, &[CB], Refresh::Denied)?,
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        digest()?,
    );
    f.rig.add(client)
}

#[test]
fn a_client_from_a_digest_authenticates_like_one_from_the_secret() -> Result {
    let mut f = Fixture::new()?;
    declare(&mut f)?;
    let code = f.code(&[("client_id", DECLARED)])?;
    let of_secret = f.redeem_as(CLIENT, "not-the-secret", &code, NOW)?;
    assert_eq!(
        error_of(&of_secret),
        (401, r#"{"error":"invalid_client"}"#.to_owned())
    );
    for (name, presented) in [
        ("another text", "not-the-secret"),
        ("no text", ""),
        ("the digest", DIGEST),
        ("the digest in hexadecimal", DIGEST_HEX),
        ("the secret of another client", &f.secret.clone()),
    ] {
        let refused = f.redeem_as(DECLARED, presented, &code, NOW)?;
        assert_eq!(shape(&refused), shape(&of_secret), "{name}");
    }
    let id_alone = redemption_with(None, &code, &[("client_id", DECLARED)])?;
    let refused = f.exchange(&id_alone, NOW)?;
    assert_eq!(shape(&refused), shape(&of_secret), "no secret");

    let answered = tokens(&f.redeem_as(DECLARED, SECRET, &code, NOW)?)?;
    let own = f.code(&[])?;
    let like = tokens(&f.redeem(&own, NOW)?)?;
    assert_eq!(
        (answered.token_type, answered.expires_in, answered.scope),
        (like.token_type, like.expires_in, like.scope)
    );
    assert_eq!(
        f.rows(NOW)
            .get(&Key::Code(secret_digest(&code)))
            .map(Record::encode),
        Some(spent_bytes(
            DECLARED,
            &secret_digest(&answered.access_token),
            NOW.secs() + 3_600
        ))
    );
    Ok(())
}
