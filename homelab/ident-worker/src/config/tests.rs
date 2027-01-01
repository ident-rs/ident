use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ident_accounts::Method;
use ident_host::{Address, Bundle, ClientsError, EntryError, EntryRefusal, OwnOrigin};
use ident_oidc_provider::IssuerUrl;
use ident_webauthn_rp::RpId;

use super::{Met, Refused, Settings, Variable, meet, peppers, settings, variable};
use crate::outbound::RangeUrl;

type Given = Vec<(Variable, Option<String>)>;

fn given(changes: &[(Variable, Option<&str>)]) -> Given {
    let mut all = vec![
        (Variable::Issuer, Some("https://id.example.org".to_owned())),
        (Variable::RpId, Some("example.org".to_owned())),
        (Variable::ServiceName, Some("Example".to_owned())),
        (Variable::Peppers, Some("1".to_owned())),
    ];
    for (variable, text) in changes {
        all.retain(|(name, _)| name != variable);
        all.push((*variable, text.map(str::to_owned)));
    }
    all
}

fn address(issuer: &str) -> Result<Address, Refused> {
    let refused = Refused::Malformed(Variable::Issuer);
    let issuer = IssuerUrl::parse(issuer).map_err(|_| refused.clone())?;
    let own = OwnOrigin::of(&issuer).map_err(|_| refused.clone())?;
    let rp = RpId::parse("example.org").map_err(|_| refused.clone())?;
    Address::new(issuer, own, rp).map_err(|_| refused)
}

fn with(variable: Variable, text: &str) -> Result<Settings, Refused> {
    settings(&given(&[(variable, Some(text))]))
}

#[test]
fn a_name_is_a_variable_a_secret_or_refused() {
    for one in Variable::ALL {
        assert_eq!(variable(one.name()), Ok(Some(one)));
    }
    for number in [2, 14] {
        let piece = Ok(Some(Variable::ClientsPiece(number)));
        assert_eq!(variable(&format!("IDENT_CLIENTS_{number}")), piece);
    }
    for name in [
        "IDENT_KEK_1",
        "IDENT_KEK_x",
        "IDENT_SETUP_DIGEST",
        "IDENT_RESTORE_KEY",
        "IDENT_RESTORE_NOTE_KEY",
        "ACCOUNTS",
        "ident_issuer",
    ] {
        assert_eq!(variable(name), Ok(None), "{name}");
    }
    for name in [
        "IDENT_",
        "IDENT_ISSUER_",
        "IDENT_REFRESH",
        "IDENT_KEK",
        "IDENT_PEPPER_1",
        "IDENT_CLIENTS_",
        "IDENT_CLIENTS_1",
        "IDENT_CLIENTS_02",
        "IDENT_CLIENTS_15",
    ] {
        assert_eq!(variable(name), Err(Refused::Unknown(name.to_owned())));
    }
}

#[test]
fn the_versions_of_the_peppers_are_decimals_with_commas() {
    for (text, want) in [("1", &[1][..]), ("1,2,10", &[1, 2, 10]), ("2,1", &[2, 1])] {
        assert_eq!(peppers(text).as_deref(), Some(want), "{text}");
    }
    for text in ["", ",", "1,", "1, 2", "01", "+1", "1;2", "4294967296"] {
        assert_eq!(peppers(text), None, "{text}");
    }
    for text in ["", "0", "1,1", "1,256"] {
        let refused = with(Variable::Peppers, text).err();
        assert_eq!(
            refused,
            Some(Refused::Malformed(Variable::Peppers)),
            "{text}"
        );
    }
}

#[test]
fn what_is_not_set_has_its_default() -> Result<(), Refused> {
    let made = settings(&given(&[]))?;
    assert_eq!(made.at, "https://id.example.org");
    assert_eq!(made.address, address("https://id.example.org")?);
    assert_eq!(made.clients, None);
    let times = made.lifetimes;
    assert_eq!(
        [
            times.code(),
            times.access_token(),
            times.id_token(),
            times.ticket(),
            times.refresh()
        ],
        [60, 600, 600, 600, 2_592_000]
    );
    for method in [Method::Passkey, Method::PasswordTotp] {
        assert_eq!(made.sessions.absolute(method), 2_592_000);
        assert_eq!(made.sessions.idle(method), 604_800);
    }
    Ok(())
}

#[test]
fn each_time_is_the_one_its_variable_names() -> Result<(), Refused> {
    let made = settings(&given(&[
        (Variable::CodeSecs, Some("31")),
        (Variable::AccessTokenSecs, Some("32")),
        (Variable::IdTokenSecs, Some("33")),
        (Variable::TicketSecs, Some("34")),
        (Variable::RefreshSecs, Some("35")),
        (Variable::PasskeyAbsoluteSecs, Some("90001")),
        (Variable::PasskeyIdleSecs, Some("80002")),
        (Variable::PairAbsoluteSecs, Some("90003")),
        (Variable::PairIdleSecs, Some("80004")),
    ]))?;
    let times = made.lifetimes;
    assert_eq!(
        [
            times.code(),
            times.access_token(),
            times.id_token(),
            times.ticket(),
            times.refresh()
        ],
        [31, 32, 33, 34, 35]
    );
    assert_eq!(made.sessions.absolute(Method::Passkey), 90_001);
    assert_eq!(made.sessions.idle(Method::Passkey), 80_002);
    assert_eq!(made.sessions.absolute(Method::PasswordTotp), 90_003);
    assert_eq!(made.sessions.idle(Method::PasswordTotp), 80_004);
    Ok(())
}

#[test]
fn a_missing_variable_is_named() {
    for variable in [Variable::Issuer, Variable::RpId, Variable::ServiceName] {
        let mut rest = given(&[]);
        rest.retain(|(name, _)| *name != variable);
        assert_eq!(settings(&rest).err(), Some(Refused::Missing(variable)));
    }
}

#[test]
fn a_mail_binding_needs_a_sender() -> Result<(), Refused> {
    let without = settings(&given(&[]))?;
    assert_eq!(without.from, None);
    assert_eq!(without.sender(false), Ok(()));
    let missing = Refused::Missing(Variable::MailFrom);
    assert_eq!(without.sender(true), Err(missing));
    let made = with(Variable::MailFrom, "id@example.org")?;
    assert_eq!(
        made.from.as_ref().map(|from| from.as_str()),
        Some("id@example.org")
    );
    assert_eq!((made.sender(true), made.sender(false)), (Ok(()), Ok(())));
    Ok(())
}

#[test]
fn the_range_service_is_the_one_its_variable_names() -> Result<(), Refused> {
    assert_eq!(settings(&given(&[]))?.ranges, None);
    let url = "https://ranges.example.org/range/";
    let made = with(Variable::BreachRangeUrl, url)?;
    assert_eq!(made.ranges, RangeUrl::parse(url));
    assert_ne!(made.ranges, None);
    Ok(())
}

#[test]
fn a_region_is_one_that_cloudflare_names() -> Result<(), Refused> {
    for name in [
        "wnam", "enam", "sam", "weur", "eeur", "apac", "apac-ne", "apac-se", "oc", "afr", "me",
    ] {
        with(Variable::Near, name)?;
    }
    Ok(())
}

#[test]
fn a_value_of_another_form_is_named() {
    for variable in Variable::ALL {
        let no_text = settings(&given(&[(variable, None)]));
        assert_eq!(no_text.err(), Some(Refused::Malformed(variable)));
    }
    for (variable, text) in [
        (Variable::Issuer, "http://id.example.org"),
        (Variable::Issuer, "https://id.example.org/"),
        (Variable::Issuer, "https://id.example.org:443"),
        (Variable::RpId, "id.example.com"),
        (Variable::RpId, "ample.org"),
        (Variable::RpId, "org"),
        (Variable::RpId, "a.id.example.org"),
        (Variable::RpId, ""),
        (Variable::ServiceName, ""),
        (Variable::MailFrom, ""),
        (Variable::MailFrom, "Gate <gate@example.org>"),
        (Variable::BreachRangeUrl, ""),
        (Variable::BreachRangeUrl, "http://ranges.example.org/"),
        (Variable::BreachRangeUrl, "https://ranges.example.org"),
        (Variable::Near, ""),
        (Variable::Near, "any"),
        (Variable::Near, "ENAM"),
        (Variable::Near, "enam "),
        (Variable::Near, "eu"),
        (Variable::CodeSecs, ""),
        (Variable::CodeSecs, "+60"),
        (Variable::CodeSecs, "060"),
        (Variable::CodeSecs, "60 "),
        (Variable::PairIdleSecs, "-1"),
        (Variable::PairIdleSecs, "18446744073709551616"),
    ] {
        assert_eq!(
            with(variable, text).err(),
            Some(Refused::Malformed(variable)),
            "{text}"
        );
    }
    for text in ["0", "18446744073709551615"] {
        assert_eq!(
            with(Variable::RefreshSecs, text).err(),
            Some(Refused::Lifetimes)
        );
        assert_eq!(
            with(Variable::PasskeyIdleSecs, text).err(),
            Some(Refused::Sessions)
        );
    }
}

#[test]
fn an_issuer_with_a_path_is_served_at_its_origin() -> Result<(), Refused> {
    let made = with(Variable::Issuer, "https://id.example.org:8443/a/b")?;
    assert_eq!(made.at, "https://id.example.org:8443");
    assert_eq!(made.address, address("https://id.example.org:8443/a/b")?);
    Ok(())
}

#[test]
fn a_deployment_offers_passwords_once_it_names_a_range_service() -> Result<(), String> {
    let url = "https://ranges.example.org/range/";
    for (changes, want) in [
        (&[][..], "passwords: false"),
        (&[(Variable::BreachRangeUrl, Some(url))], "passwords: true"),
    ] {
        let pages = Bundle::read(b"[]", |_| None).map_err(|e| format!("{e:?}"))?;
        let made = settings(&given(changes)).and_then(|read| read.deployment(pages, true));
        let made = format!("{:?}", made.map_err(|e| format!("{e:?}"))?);
        assert!(made.contains(want), "{want}");
    }
    Ok(())
}

#[test]
fn a_refused_list_of_clients_makes_no_deployment() -> Result<(), String> {
    let made = |list| {
        let pages = Bundle::read(b"[]", |_| None).map_err(|e| format!("{e:?}"))?;
        let read = with(Variable::Clients, list).map_err(|e| e.to_string())?;
        Ok::<_, String>(read.deployment(pages, false).err())
    };
    assert_eq!(made(r#"{"clients":[]}"#)?, None);
    assert_eq!(made("[]")?, Some(Refused::Clients(ClientsError::Malformed)));
    Ok(())
}

#[test]
fn a_list_in_pieces_is_the_whole_one_or_refused() -> Result<(), String> {
    let made = |pieces: &[(u8, Option<&str>)]| {
        let changes: Vec<_> = pieces
            .iter()
            .map(|(number, text)| match number {
                1 => (Variable::Clients, *text),
                _ => (Variable::ClientsPiece(*number), *text),
            })
            .collect();
        let pages = Bundle::read(b"[]", |_| None).map_err(|e| format!("{e:?}"))?;
        let read = settings(&given(&changes));
        Ok::<_, String>(read.and_then(|read| {
            read.deployment(pages, true)?;
            Ok(read.clients)
        }))
    };
    let [one, two, three] = [r#"{"clients":"#, "[],", r#""resources":[]}"#].map(Some);
    let whole = r#"{"clients":[],"resources":[]}"#.to_owned();
    assert_eq!(
        made(&[(3, three), (1, one), (2, two)])?,
        Ok(Some(whole.clone()))
    );
    let whole = Some(whole.as_str());
    let malformed = Refused::Clients(ClientsError::Malformed);
    for pieces in [
        &[(2, two), (3, three)][..],
        &[(1, one), (3, three)],
        &[(1, one), (2, two)],
        &[(1, one)],
        &[(2, whole)],
        &[(1, one), (2, two), (3, three), (4, three)],
        &[(1, whole), (2, whole)],
        &[(1, whole), (2, Some(""))],
        &[(1, whole), (2, Some(" "))],
        &[(1, whole), (3, two)],
    ] {
        assert_eq!(made(pieces)?, Err(malformed.clone()), "{pieces:?}");
    }
    assert_eq!(
        made(&[(1, whole), (2, None)])?.map_err(|e| e.to_string()),
        Err("IDENT_CLIENTS is malformed".to_owned())
    );
    Ok(())
}

#[test]
fn a_refusal_names_what_was_refused() {
    for (refused, want) in [
        (
            Refused::Unknown("IDENT_X".to_owned()),
            "IDENT_X is no variable of this Worker",
        ),
        (Refused::Missing(Variable::RpId), "IDENT_RP_ID is missing"),
        (
            Refused::Malformed(Variable::CodeSecs),
            "IDENT_CODE_SECS is malformed",
        ),
        (
            Refused::Clients(ClientsError::Client(
                2,
                EntryRefusal {
                    member: "groups",
                    why: EntryError::Value,
                },
            )),
            "IDENT_CLIENTS is refused: groups of client 3 is not one that can be taken",
        ),
    ] {
        assert_eq!(refused.to_string(), want);
    }
}

#[test]
fn only_a_request_to_the_own_origin_from_a_known_address_is_served() {
    let own = "https://id.example.org";
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    assert_eq!(meet(own, own, Some("192.0.2.7")), Met::Served(v4));
    assert_eq!(meet(own, own, Some("2001:db8::1")), Met::Served(v6));
    for at in [
        "http://id.example.org",
        "https://id.example.org:8443",
        "https://ident.example.dev",
        "null",
    ] {
        assert_eq!(meet(own, at, Some("192.0.2.7")), Met::Misdirected, "{at}");
    }
    for client in [None, Some(""), Some("192.0.2.7, 192.0.2.8"), Some("ada")] {
        assert_eq!(meet(own, own, client), Met::Unaddressed, "{client:?}");
    }
}
