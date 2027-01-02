use ident_base::{Guard, Store, UnixTime};
use ident_oidc_provider::{
    Admission, BackchannelLogout, Client, ClientId, ConsentPolicy, ErrorKind, Group, Key, Pkce,
    Record, RedirectUri, Refresh, Registration, RoleClaim, TokenAlg, register,
};
use ident_testkit::{Counting, MemStore, unhex};

use crate::common::{Result, golden};

const NOW: UnixTime = UnixTime::new(1_700_000_000);
const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
// computed outside this crate
const SECRET_DIGEST: &str = "ea866a757e4c38babfa8127cbe9a409d3e1f93a00ff1488ff735fcf917afffd0";
// computed outside this crate
const ID_DIGEST: &str = "ed8462e1cfbe0f3a5cd09f77c657b5207d2916d22df6b242e73fe3a83321944c";

fn uris(list: &[&str]) -> Result<Vec<RedirectUri>> {
    list.iter().map(|u| Ok(RedirectUri::parse(u)?)).collect()
}

fn registration(list: &[&str], refresh: Refresh) -> Result<Registration> {
    Ok(Registration::new(
        ClientId::parse("s6BhdRkqt3")?,
        uris(list)?,
        refresh,
        TokenAlg::Rs256,
        Admission::EVERYBODY,
    )?)
}

fn kind(list: &[&str]) -> Result<Option<ErrorKind>> {
    Ok(Registration::new(
        ClientId::parse("c")?,
        uris(list)?,
        Refresh::Denied,
        TokenAlg::Rs256,
        Admission::EVERYBODY,
    )
    .err()
    .map(|e| e.kind()))
}

#[test]
fn https_loopback_http_and_reverse_domain_schemes_register() -> Result {
    for ok in [
        "https://app.example/cb",
        "https://localhost.emobix.co.uk:8443/test/a/ident/callback",
        "https://app.example:8443/cb?x=1",
        "https://[2001:db8::1]/cb",
        "http://127.0.0.1/cb",
        "http://127.0.0.1:8080/cb",
        "http://[::1]:49152/cb",
        "com.example.app:/oauth2redirect",
        "com.example.app://cb",
    ] {
        assert_eq!(kind(&[ok])?, None, "{ok}");
    }
    Ok(())
}

#[test]
fn a_script_data_file_or_remote_http_uri_is_malformed() -> Result {
    for bad in [
        "javascript:alert(1)",
        "JavaScript:alert(1)",
        "data:text/html,x",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "blob:https://app.example/x",
        "mailto:a@example.com",
        "ftp://app.example/cb",
        "http://app.example/cb",
        "http://localhost/cb",
        "http://127.0.0.1.example/cb",
        "http://user@127.0.0.1/cb",
        "https://user@app.example/cb",
        "https:cb",
        "https:/cb",
        "https:///cb",
        "HTTPS://app.example/cb",
        "app:/cb",
        "Com.Example.App:/cb",
    ] {
        assert_eq!(kind(&[bad])?, Some(ErrorKind::Malformed), "{bad}");
    }
    Ok(())
}

#[test]
fn one_bad_uri_among_good_ones_refuses_the_registration() -> Result {
    assert_eq!(
        kind(&["https://a.example/cb", "javascript:alert(1)"])?,
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn one_to_eight_uris_register() -> Result {
    let many: Vec<String> = (0..9).map(|i| format!("https://a.example/{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(kind(&[])?, Some(ErrorKind::Missing));
    assert_eq!(kind(many.get(..1).ok_or("none")?)?, None);
    assert_eq!(kind(many.get(..8).ok_or("none")?)?, None);
    assert_eq!(kind(&many)?, Some(ErrorKind::TooLarge));
    Ok(())
}

#[test]
fn a_public_client_registers_as_the_golden_public_row() -> Result {
    let client = Client::public(registration(&["https://app.example/cb"], Refresh::Allowed)?);
    let effect = register(client, &mut Counting);
    let puts: Vec<_> = effect.puts().collect();
    let [(key, record, expiry)] = puts.as_slice() else {
        return Err("not one put".into());
    };
    assert_eq!(
        **key,
        Key::Client(ident_base::Digest::from_bytes(
            unhex(ID_DIGEST).try_into().map_err(|_| "len")?
        ))
    );
    assert_eq!(*expiry, None);
    assert_eq!(record.encode(), golden("client-public")?);
    let Key::Client(digest) = **key else {
        return Err("not a client's key".into());
    };
    assert_eq!(
        effect.guards().collect::<Vec<_>>(),
        vec![Guard::Absent(*key), Guard::Absent(&Key::Resource(digest))]
    );
    assert_eq!(effect.deletes().count(), 0);
    Ok(())
}

#[test]
fn a_confidential_client_stores_the_digest_of_the_secret_it_shows_once() -> Result {
    let (client, secret) = Client::confidential(
        registration(&["https://app.example/cb"], Refresh::Denied)?,
        Pkce::IfSent,
        ConsentPolicy::Preauthorized,
        &mut Counting,
    );
    assert_eq!(secret.to_text(), SECRET);
    assert_eq!(format!("{secret:?}"), "ClientSecret(SecretBytes(redacted))");
    let effect = register(client, &mut Counting);
    let [(_, record, _)] = effect.puts().collect::<Vec<_>>()[..] else {
        return Err("not one put".into());
    };
    let mut want = vec![1, 2, 1];
    want.extend(unhex(SECRET_DIGEST));
    want.extend([1, 0, 0, 0, 1, 2, 0, 0, 1, 0, 22]);
    want.extend(b"https://app.example/cb\0\x02\0\0\0\0\0");
    assert_eq!(record.encode(), want);
    Ok(())
}

#[test]
fn the_registered_id_token_algorithm_is_the_tag_after_the_consent_tag() -> Result {
    for (alg, tag) in [
        (TokenAlg::Es256, 1),
        (TokenAlg::Rs256, 2),
        (TokenAlg::MlDsa65, 3),
    ] {
        let registration = Registration::new(
            ClientId::parse("s6BhdRkqt3")?,
            uris(&["https://app.example/cb"])?,
            Refresh::Allowed,
            alg,
            Admission::EVERYBODY,
        )?;
        let effect = register(Client::public(registration), &mut Counting);
        let [(_, record, _)] = effect.puts().collect::<Vec<_>>()[..] else {
            return Err("not one put".into());
        };
        let mut want = vec![1, 2, 0, 0, 1, 0, 0, 0, tag, 0, 0, 1, 0, 22];
        want.extend(b"https://app.example/cb\0\x02\0\0\0\0\0");
        assert_eq!(record.encode(), want, "{alg:?}");
    }
    Ok(())
}

#[test]
fn a_client_is_registered_once_and_read_back_whole() -> Result {
    let mut store: MemStore<Key, Record> = MemStore::new();
    let client = Client::public(registration(&["https://app.example/cb"], Refresh::Allowed)?);
    let first = register(client.clone(), &mut Counting);
    let key = *first.puts().next().ok_or("no put")?.0;
    let applied = store.apply(&first, NOW).map_err(|_| "store")?;
    assert_eq!(applied.map(|r| r.effect_id()).ok(), Some(first.id()));
    let again = register(client, &mut ident_testkit::seeded(1));
    let conflict = store.apply(&again, NOW).map_err(|_| "store")?;
    assert_eq!(
        conflict.err().map(|c| c.failures().to_vec()),
        Some(vec![(key, ident_base::Failure::Present)])
    );
    let rows = store.load(&[key], NOW).map_err(|_| "store")?;
    let want = first.puts().next().ok_or("no put")?.1.clone();
    assert!(matches!(rows.get(&key), Some(ident_base::Slot::Row(row)) if *row.record() == want));
    Ok(())
}

#[test]
fn a_back_channel_logout_address_is_https_at_a_name() -> Result {
    let kind = |uri: &str| BackchannelLogout::new(uri, false).err().map(|e| e.kind());
    for ok in [
        "https://app.example/bye",
        "https://app.example:8443/bye?from=id",
        "https://10.example/bye",
        "https://app.example./bye",
        "https://notlocalhost/bye",
    ] {
        assert_eq!(kind(ok), None, "{ok}");
    }
    // the hosts that the WHATWG URL Standard's host parser reads as 127.0.0.1 or another address among them
    for bad in [
        "http://app.example/bye",
        "http://127.0.0.1/bye",
        "com.example.app:/bye",
        "https:///bye",
        "https://user@app.example/bye",
        "https://app.example/bye#now",
        "https://10.0.0.1/bye",
        "https://172.16.0.1/bye",
        "https://192.168.1.1/bye",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/bye",
        "https://0.0.0.0/bye",
        "https://0177.0.0.1/bye",
        "https://127.0.0.1./bye",
        "https://127.1/bye",
        "https://2130706433/bye",
        "https://0x7f000001/bye",
        "https://127.0.0.0x1/bye",
        "https://127.0.0.0X/bye",
        "https://[::1]/bye",
        "https://[::]/bye",
        "https://[fe80::1]/bye",
        "https://[fc00::1]/bye",
        "https://[fd12:3456::1]/bye",
        "https://[::ffff:127.0.0.1]/bye",
        "https://[::ffff:10.0.0.1]/bye",
        "https://[::ffff:169.254.169.254]/bye",
        "https://[::ffff:7f00:1]/bye",
        "https://localhost/bye",
        "https://LOCALHOST.:8443/bye",
        "https://app.localhost/bye",
        "https://%6cocalhost/bye",
    ] {
        assert_eq!(kind(bad), Some(ErrorKind::Malformed), "{bad}");
    }
    let long = |n: usize| format!("https://a.example/{}", "a".repeat(n - 18));
    assert_eq!(kind(&long(2_048)), None);
    assert_eq!(kind(&long(2_049)), Some(ErrorKind::TooLarge));
    let full = |i: usize| format!("https://a.example/{i}{}", "a".repeat(2_029));
    let full: Vec<String> = (0..7).map(full).collect();
    let full: Vec<&str> = full.iter().map(String::as_str).collect();
    let (half, more) = (long(1_024), long(1_025));
    let both = |told: &str, first: bool| -> Result<Option<ErrorKind>> {
        let told = BackchannelLogout::new(told, true)?;
        let (r, out) = (registration(&full, Refresh::Denied)?, uris(&[&half])?);
        let read = if first {
            r.with_backchannel_logout(told)
                .and_then(|r| r.with_logout_uris(out))
        } else {
            r.with_logout_uris(out)
                .and_then(|r| r.with_backchannel_logout(told))
        };
        Ok(read.err().map(|e| e.kind()))
    };
    for first in [true, false] {
        assert_eq!(both(&half, first)?, None);
        assert_eq!(both(&more, first)?, Some(ErrorKind::TooLarge));
    }
    Ok(())
}

#[test]
fn a_role_claim_has_a_name_of_its_own_and_a_value_for_each_group() -> Result {
    let kind = |name: &str, roles: &[(String, String)]| -> Result<Option<ErrorKind>> {
        let roles = roles
            .iter()
            .map(|(group, value)| Ok((Group::parse(group)?, value.clone())))
            .collect::<Result<_>>()?;
        Ok(RoleClaim::new(name, roles).err().map(|e| e.kind()))
    };
    let many = |n: usize| -> Vec<(String, String)> {
        (0..n)
            .map(|i| (format!("g{i}"), "Viewer".to_owned()))
            .collect()
    };
    let one = |value: &str| vec![("staff".to_owned(), value.to_owned())];
    for ok in [
        "app_role",
        "roles",
        "https://app.example/role",
        "app.example/email",
        "user_role",
        &"r".repeat(128),
    ] {
        assert_eq!(kind(ok, &many(8))?, None, "{ok}");
    }
    for bad in [
        "",
        "a role",
        "r\u{f6}le",
        "sub",
        "sid",
        "email",
        "groups",
        "nonce",
        "Sub",
        "Email",
        "emailVerified",
        "e-mail",
        "PREFERRED_USERNAME",
        "userName",
        "upn",
        "login",
        "_",
    ] {
        assert_eq!(kind(bad, &many(1))?, Some(ErrorKind::Malformed), "{bad}");
    }
    assert_eq!(kind(&"r".repeat(129), &many(1))?, Some(ErrorKind::TooLarge));
    assert_eq!(kind("app_role", &[])?, Some(ErrorKind::Missing));
    assert_eq!(kind("app_role", &many(9))?, Some(ErrorKind::TooLarge));
    assert_eq!(kind("app_role", &one(&"v".repeat(64)))?, None);
    assert_eq!(
        kind("app_role", &one(&"v".repeat(65)))?,
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(kind("app_role", &one(""))?, Some(ErrorKind::Malformed));
    assert_eq!(kind("app_role", &one("a\nb"))?, Some(ErrorKind::Malformed));
    let twice = [one("Editor"), one("Viewer")].concat();
    assert_eq!(kind("app_role", &twice)?, Some(ErrorKind::Duplicate));
    Ok(())
}
