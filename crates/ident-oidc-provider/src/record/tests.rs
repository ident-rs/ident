use ident_base::{
    Codec, Digest, Effect, ErrorKind, Row, Rows, Slot, Store, UnixTime, Version, b64url_decode,
};
use ident_testkit::{Framed, MemStore, seeded};

use super::{
    AccessRecord, AssertionRecord, Auth, ClientKeys, ClientRecord, CodeRecord, ConsentPolicy,
    ConsentRecord, Key, MAX_RECORD, MAX_URIS, Pkce, Reauth, Record, Refresh, RefreshRecord,
    Request, Requested, SecretMethod, Session, SpentRecord, Stage, TicketRecord, Writer,
};
use crate::admission::{
    Admission, MAX_CLIENT_GROUPS, MAX_ROLE, MAX_ROLE_CLAIM, MAX_ROLES, RoleClaim,
};
use crate::alg::TokenAlg;
use crate::assertion::{ClientKey, MAX_CLIENT_KEYS};
use crate::client::Incarnation;
use crate::device::{DeviceGrant, DeviceRecord, UserCodeRecord};
use crate::device_approve::{Approval, FreshLogin};
use crate::device_decide::State;
use crate::device_poll::Pace;
use crate::names::{ClientId, Opaque, Scopes, Subject};
use crate::profile::{Acr, Amr, Email, Group, MAX_GROUPS, Name, Profile, Sid, Username};
use crate::reached::{MAX_REACHED_CLIENTS, Mark, Reach, ReachedRecord, Registered};
use crate::resource::{MAX_RESOURCE_GRANTS, ResourceGrant, ResourceId, ResourceRecord};
use crate::subject::Generation;
use crate::uri::{BackchannelLogout, RedirectUri};

type Result<T = ()> = core::result::Result<T, Box<dyn core::error::Error>>;

const INCARNATION: Incarnation = Incarnation::from_bytes(*b"@ABCDEFGHIJKLMNO");

fn golden(name: &str) -> Result<Vec<u8>> {
    let hex = include_str!("../../tests/golden/record.txt")
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .ok_or_else(|| format!("no golden {name}"))?;
    Ok(ident_testkit::unhex(hex))
}

fn digest(first: u8) -> Digest {
    Digest::from_bytes(core::array::from_fn(|i| {
        first.wrapping_add(u8::try_from(i).unwrap_or(0))
    }))
}

fn uri() -> Result<RedirectUri> {
    Ok(RedirectUri::parse("https://app.example/cb")?)
}

fn user() -> Result<Subject> {
    Ok(Subject::parse("user-1")?)
}

fn session() -> Result<Session> {
    Ok(Session::new(
        Sid::parse("sid-1")?,
        Acr::parse("https://ident.rs/acr/pwd")?,
        vec![Amr::parse("pwd")?, Amr::parse("mfa")?],
    )?)
}

fn profile() -> Result<Profile> {
    Ok(Profile::new(
        Username::parse("alice")?,
        Email::parse("alice@example.org")?,
        true,
        Name::parse("Alice Liddell")?,
        vec![Group::parse("staff")?, Group::parse("admin")?],
    )?)
}

fn decoded(name: &str) -> Result<Record> {
    Ok(Record::decode(&golden(name)?)?)
}

fn bound(name: &str) -> Result<usize> {
    Ok(include_str!("../../tests/golden/record-bounds.txt")
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .ok_or_else(|| format!("no bound {name}"))?
        .parse()?)
}

const T0: UnixTime = UnixTime::new(1_699_999_000);
const T2: UnixTime = UnixTime::new(1_700_000_600);

#[test]
fn a_public_and_a_confidential_client_decode_to_their_fields() -> Result {
    assert_eq!(
        decoded("client-public")?,
        Record::Client(ClientRecord {
            auth: Auth::Public,
            uris: vec![uri()?],
            logout_uris: Vec::new(),
            refresh: Refresh::Allowed,
            device: DeviceGrant::Denied,
            fresh: FreshLogin::NotRequired,
            id_token_alg: TokenAlg::Rs256,
            admission: Admission::EVERYBODY,
            resources: Vec::new(),
            name: None,
            backchannel: None,
            role_claim: None,
            incarnation: None,
            amr: None,
        })
    );
    assert_eq!(
        decoded("client-confidential")?,
        Record::Client(ClientRecord {
            auth: Auth::Confidential {
                secret: digest(0xa0),
                method: SecretMethod::Basic,
                pkce: Pkce::IfSent,
                consent: ConsentPolicy::Preauthorized,
            },
            uris: vec![
                RedirectUri::parse("https://a.example/cb")?,
                RedirectUri::parse("https://b.example/cb?x=1")?
            ],
            logout_uris: vec![
                RedirectUri::parse("https://a.example/out")?,
                RedirectUri::parse("com.example.app:/out")?
            ],
            refresh: Refresh::Denied,
            device: DeviceGrant::Allowed,
            fresh: FreshLogin::Required,
            id_token_alg: TokenAlg::Es256,
            admission: Admission::EVERYBODY,
            resources: Vec::new(),
            name: None,
            backchannel: None,
            role_claim: None,
            incarnation: None,
            amr: None,
        })
    );
    Ok(())
}

#[test]
fn a_resource_and_a_client_with_grants_or_groups_decode_to_their_fields() -> Result {
    assert_eq!(
        decoded("resource")?,
        Record::Resource(ResourceRecord {
            alg: TokenAlg::Es256,
            scopes: Scopes::parse("read write")?,
        })
    );
    let Record::Client(client) = decoded("client-resources")? else {
        return Err("not a client".into());
    };
    let grant = |id: &str, scopes: &str| -> Result<ResourceGrant> {
        Ok(ResourceGrant::new(
            ResourceId::parse(id)?,
            Scopes::parse(scopes)?,
        ))
    };
    assert_eq!(
        client.resources,
        [
            grant("https://api.example/v1", "read")?,
            grant("https://mcp.example", "read write")?,
        ]
    );
    assert_eq!(client.uris, [uri()?]);
    assert_eq!(client.admission, Admission::EVERYBODY);
    let Record::Client(client) = decoded("client-groups")? else {
        return Err("not a client".into());
    };
    assert_eq!(
        client.admission.named(),
        [Group::parse("admin")?, Group::parse("staff")?]
    );
    Ok(())
}

#[test]
fn a_client_that_nobody_enters_yet_and_one_with_every_member_decode_to_their_fields() -> Result {
    let Record::Client(nobody) = decoded("client-nobody")? else {
        return Err("not a client".into());
    };
    assert_eq!(nobody.admission(), &Admission::NOBODY);
    assert!(!nobody.admits(profile()?.groups()));
    let Record::Client(whole) = decoded("client-whole")? else {
        return Err("not a client".into());
    };
    assert_eq!(
        (nobody.incarnation, whole.incarnation),
        (None, Some(INCARNATION))
    );
    assert_eq!(whole.secret_method(), Some(SecretMethod::Post));
    assert_eq!(whole.name(), Some(&Name::parse("Fotos für alle")?));
    let told = whole.backchannel_logout().ok_or("not told")?;
    assert_eq!(
        (told.uri(), told.session_required()),
        ("https://app.example/bye?from=id", true)
    );
    let claim = whole.role_claim().ok_or("no claim")?;
    assert_eq!(claim.name(), "app_role");
    assert_eq!(
        claim.roles(),
        [
            (Group::parse("staff")?, "Editor".to_owned()),
            (Group::parse("admin")?, "Grafana Admin".to_owned()),
        ]
    );
    let amr = Some(Amr::parse("pop")?);
    let wanting = Record::Client(ClientRecord { amr, ..whole });
    assert_eq!(decoded("client-amr")?, wanting);
    Ok(())
}

fn stored(tag: u8, kid: &str, public: &[&str]) -> Result<ClientKey> {
    let public: Vec<u8> = public
        .iter()
        .map(|text| b64url_decode(text))
        .collect::<core::result::Result<Vec<_>, _>>()?
        .concat();
    Ok(ClientKey::stored(tag, kid, &public)?)
}

#[test]
fn a_machine_client_and_a_spent_assertion_decode_to_their_fields() -> Result {
    let grant = ResourceGrant::new(
        ResourceId::parse("https://api.example/v1")?,
        Scopes::parse("read")?,
    );
    let es = [
        "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    ];
    let ed = ["11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"];
    let machine = |keys, resources| -> Result<Record> {
        Ok(Record::Client(ClientRecord {
            auth: Auth::Machine(ClientKeys::of(keys)?),
            uris: Vec::new(),
            logout_uris: Vec::new(),
            refresh: Refresh::Denied,
            device: DeviceGrant::Denied,
            fresh: FreshLogin::NotRequired,
            id_token_alg: TokenAlg::Es256,
            admission: Admission::NOBODY,
            resources,
            name: None,
            backchannel: None,
            role_claim: None,
            incarnation: None,
            amr: None,
        }))
    };
    assert_eq!(
        decoded("client-machine")?,
        machine(
            vec![stored(1, "es", &es)?, stored(4, "ed", &ed)?],
            vec![grant]
        )?
    );
    assert_eq!(
        decoded("assertion")?,
        Record::Assertion(AssertionRecord { expires: T2 })
    );
    Ok(())
}

#[test]
fn each_algorithm_tag_decodes_to_its_algorithm() -> Result {
    let public = golden("client-public")?;
    for (tag, alg) in [
        (1, TokenAlg::Es256),
        (2, TokenAlg::Rs256),
        (3, TokenAlg::MlDsa65),
    ] {
        let mut bytes = public.clone();
        *bytes.get_mut(8).ok_or("a short record")? = tag;
        let Record::Client(client) = Record::decode(&bytes)? else {
            return Err("not a client".into());
        };
        assert_eq!(client.id_token_alg(), alg);
    }
    Ok(())
}

#[test]
fn a_code_decodes_to_its_fields_with_and_without_the_optional_ones() -> Result {
    assert_eq!(
        decoded("code")?,
        Record::Code(CodeRecord {
            client: digest(0),
            redirect_uri: uri()?,
            challenge: Some(digest(0xa0)),
            nonce: Some(Opaque::parse("n-0S6_WzA2Mj")?),
            sub: user()?,
            auth_time: T0,
            generation: Generation::new(7),
            session: Some(session()?),
            scopes: Scopes::parse("openid email")?,
            resource: None,
            offline: true,
            expires: T2,
        })
    );
    assert_eq!(
        decoded("code-bare")?,
        Record::Code(CodeRecord {
            client: digest(0),
            redirect_uri: uri()?,
            challenge: None,
            nonce: None,
            sub: user()?,
            auth_time: T0,
            generation: Generation::new(7),
            session: None,
            scopes: Scopes::parse("openid")?,
            resource: None,
            offline: false,
            expires: T2,
        })
    );
    Ok(())
}

#[test]
fn a_spent_code_and_a_refresh_token_decode_to_their_fields() -> Result {
    assert_eq!(
        decoded("code-spent")?,
        Record::CodeSpent(SpentRecord {
            client: digest(0),
            access: Some(digest(0xc0)),
            successor: Some(digest(0xa0)),
            expires: T2,
        })
    );
    assert_eq!(
        decoded("code-spent-bare")?,
        Record::CodeSpent(SpentRecord {
            client: digest(0),
            access: Some(digest(0xc0)),
            successor: None,
            expires: T2,
        })
    );
    assert_eq!(
        decoded("code-spent-refused")?,
        Record::CodeSpent(SpentRecord {
            client: digest(0),
            access: None,
            successor: None,
            expires: T2,
        })
    );
    assert_eq!(
        decoded("refresh")?,
        Record::Refresh(RefreshRecord {
            client: digest(0),
            sub: user()?,
            auth_time: T0,
            generation: Generation::new(7),
            session: None,
            scopes: Scopes::parse("openid")?,
            resource: None,
            deadline: T2,
            access: digest(0xc0),
            rotation: 3,
        })
    );
    assert_eq!(
        decoded("refresh-session")?,
        Record::Refresh(RefreshRecord {
            client: digest(0),
            sub: user()?,
            auth_time: T0,
            generation: Generation::new(7),
            session: Some(session()?),
            scopes: Scopes::parse("email openid")?,
            resource: None,
            deadline: T2,
            access: digest(0xc0),
            rotation: 0,
        })
    );
    Ok(())
}

#[test]
fn each_grant_and_a_ticket_hold_the_resource_right_after_the_scopes() -> Result {
    let api = Some(ResourceId::parse("https://api.example/v1")?);
    let offline = Scopes::parse("offline_access openid read")?;
    let Record::Code(code) = decoded("code-resource")? else {
        return Err("not a code".into());
    };
    assert_eq!((&code.scopes, &code.resource), (&offline, &api));
    assert_eq!((code.offline, code.expires), (true, T2));
    let Record::Refresh(token) = decoded("refresh-resource")? else {
        return Err("not a refresh token".into());
    };
    assert_eq!((&token.scopes, &token.resource), (&offline, &api));
    assert_eq!((token.deadline, token.rotation), (T2, 1));
    let Record::Device(device) = decoded("device-resource")? else {
        return Err("not a device authorization".into());
    };
    assert_eq!((&device.scopes, &device.resource), (&offline, &api));
    assert_eq!((device.offline, device.expires), (true, T2));
    let Record::Ticket(ticket) = decoded("ticket-resource")? else {
        return Err("not a ticket".into());
    };
    let Requested::Authorization(request) = ticket.request else {
        return Err("not an authorization request".into());
    };
    assert_eq!(request.scopes, Scopes::parse("openid read")?);
    assert_eq!(request.resource, api);
    assert_eq!(request.challenge, Some(digest(0)));
    Ok(())
}

#[test]
fn each_ticket_stage_and_request_decode_to_their_fields() -> Result {
    let bare = Request {
        client: ClientId::parse("c1")?,
        owner: digest(0xa0),
        redirect_uri: uri()?,
        state: None,
        scopes: Scopes::parse("openid")?,
        resource: None,
        nonce: None,
        challenge: None,
        max_age: None,
        hint: None,
        login_hint: None,
        force_consent: false,
    };
    let authorization = |request| Requested::Authorization(Box::new(request));
    let ticket = |stage, request, authn| {
        Record::Ticket(TicketRecord {
            stage,
            binding: digest(0xa0),
            request,
            authn,
            issued: T0,
            expires: T2,
        })
    };
    assert_eq!(
        decoded("ticket-login")?,
        ticket(
            Stage::Login(Reauth::NotRequired),
            authorization(bare.clone()),
            None
        )
    );
    assert_eq!(
        decoded("ticket-consent")?,
        ticket(
            Stage::Consent,
            authorization(bare.clone()),
            Some((user()?, T0, Generation::new(9), None))
        )
    );
    let full = Request {
        state: Some(Opaque::parse("xyz")?),
        scopes: Scopes::parse("email openid")?,
        resource: None,
        nonce: Some(Opaque::parse("n1")?),
        challenge: Some(digest(0)),
        max_age: Some(300),
        hint: Some(user()?),
        login_hint: Some(Opaque::parse("a@example.com")?),
        force_consent: true,
        ..bare
    };
    assert_eq!(
        decoded("ticket-login-required")?,
        ticket(
            Stage::Login(Reauth::Required),
            authorization(full),
            Some((user()?, T0, Generation::new(9), Some(session()?)))
        )
    );
    let device = || Requested::Device(digest(0xc0));
    assert_eq!(
        decoded("ticket-device-login")?,
        ticket(Stage::Login(Reauth::Required), device(), None)
    );
    assert_eq!(
        decoded("ticket-device-consent")?,
        ticket(
            Stage::Consent,
            device(),
            Some((user()?, T0, Generation::new(9), Some(session()?)))
        )
    );
    Ok(())
}

#[test]
fn a_request_debug_shows_names_and_presence_only() -> Result {
    let request = Request {
        client: ClientId::parse("c1")?,
        owner: digest(0xa0),
        redirect_uri: uri()?,
        state: Some(Opaque::parse("xyz")?),
        scopes: Scopes::parse("openid")?,
        resource: None,
        nonce: Some(Opaque::parse("n1")?),
        challenge: None,
        max_age: Some(300),
        hint: Some(user()?),
        login_hint: Some(Opaque::parse("a@example.com")?),
        force_consent: false,
    };
    assert_eq!(
        format!("{request:?}"),
        r#"Request { client: ClientId("c1"), redirect_uri: RedirectUri("https://app.example/cb"), scopes: Scopes({Scope("openid")}), resource: None, state: true, nonce: true, challenge: false, max_age: Some(300), hint: true, login_hint: true, force_consent: false }"#
    );
    Ok(())
}

#[test]
fn a_session_debug_names_the_type_and_no_identifier() -> Result {
    assert_eq!(format!("{:?}", session()?), "Session { .. }");
    Ok(())
}

#[test]
fn an_access_token_decodes_to_its_fields_and_debugs_without_its_subject() -> Result {
    let access = AccessRecord {
        client: digest(0),
        owner: digest(0xc0),
        sub: user()?,
        scopes: Scopes::parse("email openid")?,
        profile: profile()?,
        expires: T2,
    };
    assert_eq!(decoded("access")?, Record::Access(access.clone()));
    let bare = AccessRecord {
        profile: Profile::new(
            Username::parse("alice")?,
            Email::parse("alice@example.org")?,
            false,
            Name::parse("Alice Liddell")?,
            Vec::new(),
        )?,
        ..access.clone()
    };
    assert_eq!(decoded("access-no-groups")?, Record::Access(bare));
    assert_eq!(
        format!("{access:?}"),
        "AccessRecord { client: Digest(000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f), scopes: Scopes({Scope(\"email\"), Scope(\"openid\")}), expires: UnixTime(1700000600), .. }"
    );
    Ok(())
}

#[test]
fn a_consent_decodes_to_its_fields() -> Result {
    assert_eq!(
        decoded("consent")?,
        Record::Consent(ConsentRecord {
            owner: digest(0),
            scopes: Scopes::parse("email openid")?,
            offline: true,
            expires: T2,
        })
    );
    Ok(())
}
#[test]
fn a_device_authorization_and_a_user_code_decode_to_their_fields() -> Result {
    let device = |scopes, offline, state| {
        Ok::<_, crate::error::Error>(Record::Device(DeviceRecord {
            client: digest(0),
            scopes: Scopes::parse(scopes)?,
            resource: None,
            offline,
            expires: T2,
            id: ClientId::parse("c1")?,
            state,
        }))
    };
    assert_eq!(
        decoded("device")?,
        device(
            "email offline_access openid",
            true,
            State::Pending(Pace {
                interval: 10,
                next: T0.secs()
            })
        )?
    );
    assert_eq!(
        decoded("device-denied")?,
        device("openid", false, State::Denied)?
    );
    let approved = decoded("device-approved")?;
    let approval = Approval {
        sub: user()?,
        auth_time: T0,
        generation: Generation::new(9),
        session: None,
    };
    assert_eq!(
        approved,
        device("openid", false, State::Approved(approval.clone()))?
    );
    assert_eq!(
        format!("{approval:?}"),
        format!("Approval {{ auth_time: {T0:?}, .. }}")
    );
    assert!(!format!("{approved:?}").contains("user-1"));
    let in_session = Approval {
        session: Some(session()?),
        ..approval
    };
    assert_eq!(
        decoded("device-approved-session")?,
        device("openid", false, State::Approved(in_session))?
    );
    assert_eq!(
        decoded("user-code")?,
        Record::UserCode(UserCodeRecord {
            device: digest(0xc0),
            client: digest(0),
            expires: T2,
        })
    );
    Ok(())
}

fn text_at(n: usize) -> String {
    "a".repeat(n)
}

fn scopes_at_bound() -> Result<Scopes> {
    let all: Vec<String> = (0..32).map(|i| format!("{i:0>128}")).collect();
    Ok(Scopes::parse(&all.join(" "))?)
}

fn uri_at_bound() -> Result<RedirectUri> {
    let base = "https://a.example/";
    Ok(RedirectUri::parse(&format!(
        "{base}{}",
        text_at(2_048 - base.len())
    ))?)
}

fn session_at_bound() -> Result<Session> {
    let amr = ["retina", "face", "iris", "user", "fpt", "geo", "hwk", "kba"];
    Ok(Session::new(
        Sid::parse(&"s".repeat(64))?,
        Acr::parse(&format!("urn:{}", "a".repeat(251)))?,
        amr.iter()
            .map(|a| Amr::parse(a))
            .collect::<core::result::Result<_, _>>()?,
    )?)
}

fn groups_at_bound(n: usize) -> Result<Vec<Group>> {
    (0..n)
        .map(|i| Ok(Group::parse(&format!("{i:02}{}", "g".repeat(30)))?))
        .collect()
}

fn profile_at_bound() -> Result<Profile> {
    let local = "l".repeat(64);
    let label = "d".repeat(63);
    let email = format!("{local}@{label}.{label}.{}", "d".repeat(61));
    Ok(Profile::new(
        Username::parse(&"u".repeat(64))?,
        Email::parse(&email)?,
        true,
        Name::parse(&"\u{1F600}".repeat(64))?,
        groups_at_bound(MAX_GROUPS)?,
    )?)
}

fn check_at_bound(record: &Record, name: &str) -> Result {
    let bytes = record.encode();
    assert_eq!(bytes.len(), bound(name)?, "{name}");
    assert!(bytes.len() <= MAX_RECORD);
    assert_eq!(&Record::decode(&bytes)?, record);
    Ok(())
}

fn grants_at_bound(n: usize) -> Result<Vec<ResourceGrant>> {
    let scopes = scopes_at_bound()?;
    (0..n)
        .map(|i| {
            let id = format!("https://a.example/{i}{}", text_at(2_029));
            Ok(ResourceGrant::new(ResourceId::parse(&id)?, scopes.clone()))
        })
        .collect()
}

fn uris_at_bound() -> Result<Vec<RedirectUri>> {
    (0..MAX_URIS)
        .map(|i| {
            let uri = format!("https://a.example/{i}{}", text_at(1_005));
            Ok(RedirectUri::parse(&uri)?)
        })
        .collect()
}

fn client_at_bound(grants: usize) -> Result<ClientRecord> {
    Ok(ClientRecord {
        auth: Auth::Confidential {
            secret: digest(0xa0),
            method: SecretMethod::Post,
            pkce: Pkce::IfSent,
            consent: ConsentPolicy::Preauthorized,
        },
        uris: uris_at_bound()?,
        logout_uris: uris_at_bound()?.split_off(1),
        refresh: Refresh::Allowed,
        device: DeviceGrant::Allowed,
        fresh: FreshLogin::Required,
        id_token_alg: TokenAlg::Rs256,
        admission: Admission::groups(groups_at_bound(MAX_CLIENT_GROUPS)?)?,
        resources: grants_at_bound(grants)?,
        name: Some(profile_at_bound()?.name().clone()),
        backchannel: Some(BackchannelLogout::new(
            uris_at_bound()?.last().ok_or("no URI")?.as_str(),
            true,
        )?),
        role_claim: Some(RoleClaim::new(
            &"r".repeat(MAX_ROLE_CLAIM),
            groups_at_bound(MAX_ROLES)?
                .into_iter()
                .map(|group| (group, "v".repeat(MAX_ROLE)))
                .collect(),
        )?),
        incarnation: Some(INCARNATION),
        amr: Some(Amr::parse("retina")?),
    })
}

fn machine_at_bound() -> Result<ClientRecord> {
    let keys = (0..MAX_CLIENT_KEYS)
        .map(|i| {
            let first = u8::try_from(i)?;
            let kid = format!("{i}{}", text_at(255));
            Ok(ClientKey::stored(3, &kid, &[first; 1_952])?)
        })
        .collect::<Result<_>>()?;
    Ok(ClientRecord::machine(
        ClientKeys::of(keys)?,
        grants_at_bound(MAX_RESOURCE_GRANTS)?,
    ))
}

fn bound_records() -> Result<Vec<Record>> {
    let scopes = scopes_at_bound()?;
    let uri = uri_at_bound()?;
    let sub = Subject::parse(&text_at(255))?;
    let opaque = Opaque::parse(&text_at(1_024))?;
    let client_id = ClientId::parse(&text_at(255))?;
    Ok(vec![
        decoded("tombstone")?,
        Record::Client(client_at_bound(MAX_RESOURCE_GRANTS)?),
        Record::Code(CodeRecord {
            client: digest(0),
            redirect_uri: uri.clone(),
            challenge: Some(digest(0xa0)),
            nonce: Some(opaque.clone()),
            sub: sub.clone(),
            auth_time: T0,
            generation: Generation::new(u64::MAX),
            session: Some(session_at_bound()?),
            scopes: scopes.clone(),
            resource: Some(ResourceId::parse(uri_at_bound()?.as_str())?),
            offline: true,
            expires: T2,
        }),
        decoded("code-spent")?,
        Record::Refresh(RefreshRecord {
            client: digest(0),
            sub: sub.clone(),
            auth_time: T0,
            generation: Generation::new(u64::MAX),
            session: Some(session_at_bound()?),
            scopes: scopes.clone(),
            resource: Some(ResourceId::parse(uri_at_bound()?.as_str())?),
            deadline: T2,
            access: digest(0xc0),
            rotation: u32::MAX,
        }),
        Record::Ticket(TicketRecord {
            stage: Stage::Login(Reauth::Required),
            binding: digest(0xb0),
            request: Requested::Authorization(Box::new(Request {
                client: client_id.clone(),
                owner: digest(0xa0),
                redirect_uri: uri,
                state: Some(Opaque::state(&text_at(4_096))?),
                scopes: scopes.clone(),
                resource: Some(ResourceId::parse(uri_at_bound()?.as_str())?),
                nonce: Some(opaque.clone()),
                challenge: Some(digest(0xa0)),
                max_age: Some(u64::MAX),
                hint: Some(sub.clone()),
                login_hint: Some(opaque),
                force_consent: true,
            })),
            authn: Some((
                sub.clone(),
                T0,
                Generation::new(u64::MAX),
                Some(session_at_bound()?),
            )),
            issued: T0,
            expires: T2,
        }),
        Record::Consent(ConsentRecord {
            owner: digest(0),
            scopes: scopes.clone(),
            offline: true,
            expires: T2,
        }),
        Record::Access(AccessRecord {
            client: digest(0),
            owner: digest(0xc0),
            sub: sub.clone(),
            scopes: scopes.clone(),
            profile: profile_at_bound()?,
            expires: T2,
        }),
        Record::Resource(ResourceRecord {
            alg: TokenAlg::Rs256,
            scopes: scopes.clone(),
        }),
        Record::Client(machine_at_bound()?),
        decoded("assertion")?,
        Record::Device(DeviceRecord {
            client: digest(0),
            scopes,
            resource: Some(ResourceId::parse(uri_at_bound()?.as_str())?),
            offline: true,
            expires: T2,
            id: client_id,
            state: State::Approved(Approval {
                sub,
                auth_time: T0,
                generation: Generation::new(u64::MAX),
                session: Some(session_at_bound()?),
            }),
        }),
        decoded("user-code")?,
        Record::Reached(ReachedRecord::stored(
            Mark {
                count: u64::MAX,
                last: T0,
            },
            (0..MAX_REACHED_CLIENTS)
                .map(|i| {
                    Ok(Reach {
                        client: ClientId::parse(&format!("{i:0255}"))?,
                        of: Registered([0xff; 8]),
                        last: T0,
                        more: true,
                        unnamed: true,
                        sessions: vec![Sid::parse(&"s".repeat(64))?],
                    })
                })
                .collect::<Result<_>>()?,
        )?),
    ])
}

const BOUND_NAMES: [&str; 14] = [
    "tombstone",
    "client",
    "code",
    "code-spent",
    "refresh",
    "ticket",
    "consent",
    "access",
    "resource",
    "client-machine",
    "assertion",
    "device",
    "user-code",
    "reached",
];

#[test]
fn every_record_kind_at_its_field_bounds_is_within_max_record() -> Result {
    let records = bound_records()?;
    assert_eq!(records.len(), BOUND_NAMES.len());
    for (record, name) in records.iter().zip(BOUND_NAMES) {
        check_at_bound(record, name)?;
    }
    let mut w = Writer(Vec::new());
    w.scopes(&scopes_at_bound()?);
    assert_eq!(w.0.len(), bound("scopes-at-bound")?);
    let third = Record::Client(client_at_bound(MAX_RESOURCE_GRANTS + 1)?).encode();
    assert_eq!(
        Record::decode(&third).map_err(|e| e.kind()),
        Err(crate::error::ErrorKind::TooLarge)
    );
    Ok(())
}

#[test]
fn max_record_is_the_base_bound() {
    assert_eq!(MAX_RECORD, ident_base::MAX_RECORD_BYTES);
}

#[test]
fn the_codec_accepts_only_what_encode_writes() -> Result {
    for (record, name) in bound_records()?.iter().zip(BOUND_NAMES) {
        let bytes = <Record as Codec>::encode(record);
        assert_eq!(bytes.len(), bound(name)?, "{name}");
        let again = <Record as Codec>::decode(&bytes).ok_or(name)?;
        assert_eq!(<Record as Codec>::encode(&again), bytes, "{name}");
        let mut more = bytes.clone();
        more.push(0);
        assert_eq!(<Record as Codec>::decode(&more), None, "{name} long");
        let short = bytes.split_last().ok_or(name)?.1;
        assert_eq!(<Record as Codec>::decode(short), None, "{name} short");
    }
    let bytes = golden("key-code")?;
    let key = <Key as Codec>::decode(&bytes).ok_or("key-code")?;
    assert_eq!(<Key as Codec>::encode(&key), bytes);
    assert_eq!(<Key as Codec>::decode(&[]), None);
    assert_eq!(<Record as Codec>::decode(&[]), None);
    Ok(())
}

#[test]
fn a_key_and_a_record_round_trip_through_a_base_frame() -> Result {
    let (key, absent) = (Key::Code(digest(7)), Key::Client(digest(8)));
    let record = decoded("code")?;
    let now = UnixTime::new(1_699_999_100);
    let effect = Effect::created(&mut seeded(1), key, record.clone(), record.expiry());
    let mut store = Framed::new(MemStore::<Key, Vec<u8>>::new());
    let receipt = Store::<Key, Record>::apply(&mut store, &effect, now);
    assert_eq!(
        receipt.map(|r| r.map(|r| r.effect_id())),
        Ok(Ok(effect.id()))
    );
    let rows: Rows<Key, Record> = store
        .load(&[absent, key], now)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        rows.get(&key),
        Some(Slot::Row(&Row::new(record.clone(), Version::new(1))))
    );
    assert_eq!(rows.get(&absent), Some(Slot::Absent));
    let frame = rows.to_frame()?;
    assert_eq!(frame.get(..2), Some(&[1, 3][..]));
    let again = Rows::<Key, Record>::from_frame(&frame)?;
    assert_eq!(again.get(&key), rows.get(&key));
    let mut bad = frame.clone();
    bad.pop();
    assert_eq!(
        Rows::<Key, Record>::from_frame(&bad)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}
