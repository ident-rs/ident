use ident_accounts::{
    AccountId, BreachRange, BrowserToken, Config, Core, CredentialLabel, Domain, Email, EnrolToken,
    Followup, Founder, FullName, Group, Groups, Key, KeyVersion, LoggedIn, MailTemplate, Older,
    PepperVersion, Record, Secrets, ServiceName, SessionBounds, SessionToken, SetupToken, Step,
    Username,
};
use ident_base::{Entropy, Rows, UnixTime};
use ident_host::Object;
use ident_testkit::{Fixed, Framed, Seeded, seeded};
use ident_webauthn_rp::{AuthenticationResponse, Origin, RegistrationResponse, RpId, Transport};

use rand_core::{TryCryptoRng, TryRng};
use rsa::traits::PublicKeyParts as _;
use sha2::{Digest as _, Sha256};

use super::{Lent, Mem, Rig, at, ok};

const CREDENTIAL: &[u8] = b"virtual-credential";
const CREATED: [u8; 32] = [0x42; 32];

pub(crate) fn core() -> Result<(Core, SetupToken), String> {
    core_with(ok(SessionBounds::builder().build())?)
}

pub(crate) fn core_with(bounds: SessionBounds) -> Result<(Core, SetupToken), String> {
    core_of(first_secrets(), bounds)
}

fn first_secrets() -> Secrets {
    let sealing = ident_base::Secret::new([1; 32]);
    Secrets::new(KeyVersion::new(1), sealing, PepperVersion::new(1))
}

pub(crate) fn core_turned() -> Result<Core, String> {
    let sealing = ident_base::Secret::new([2; 32]);
    let secrets = Secrets::new(KeyVersion::new(2), sealing, PepperVersion::new(2));
    let older = ident_base::Secret::new([1; 32]);
    let secrets = ok(secrets.retiring_seal(KeyVersion::new(1), older))?;
    let secrets = ok(secrets.older_pepper(PepperVersion::new(1)))?;
    Ok(core_of(secrets, ok(SessionBounds::builder().build())?)?.0)
}

fn core_of(secrets: Secrets, bounds: SessionBounds) -> Result<(Core, SetupToken), String> {
    linked(SetupToken::generate(&mut seeded(11)), secrets, bounds)
}

/// The same deployment with another setup link, which founds another account.
pub(crate) fn relinked() -> Result<(Core, SetupToken), String> {
    let bounds = ok(SessionBounds::builder().build())?;
    linked(
        SetupToken::generate(&mut seeded(13)),
        first_secrets(),
        bounds,
    )
}

fn linked(
    token: SetupToken,
    secrets: Secrets,
    bounds: SessionBounds,
) -> Result<(Core, SetupToken), String> {
    let config = Config::new(
        ok(RpId::parse("example.org"))?,
        ok(Origin::parse("https://example.org"))?,
        ok(ServiceName::parse("Example"))?,
        secrets,
        Some(token.digest()),
    );
    Ok((Core::new(config.session_bounds(bounds)), token))
}

struct Draws(Seeded);

impl TryRng for Draws {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.0.fill(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.0.fill(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill(out);
        Ok(())
    }
}

impl TryCryptoRng for Draws {}

/// With an RSA key, it has that in the place of its own.
pub(crate) struct Authenticator(ident_testkit::Authenticator, Option<rsa::PrivateKey>);

impl Authenticator {
    pub(crate) fn new() -> Self {
        Self::named(CREDENTIAL)
    }

    pub(crate) fn named(id: &[u8]) -> Self {
        let own =
            ident_testkit::Authenticator::new("example.org", "https://example.org", id, &[3; 32]);
        Self(own, None)
    }

    pub(crate) fn rsa() -> Result<Self, String> {
        let key = ok(rsa::PrivateKey::new(&mut Draws(seeded(77)), 2_048))?;
        Ok(Self(Self::new().0, Some(key)))
    }

    pub(crate) fn assert(&mut self, challenge: &[u8], account: &AccountId) -> Assertion {
        let mut signed = self.0.get(challenge, true);
        if let Some(key) = &self.1 {
            let data = &signed.authenticator_data[..];
            let message = [data, &Sha256::digest(&signed.client_data)].concat();
            let padding = rsa::Pkcs1v15Sign::new::<Sha256>();
            let made = key.sign(padding, &Sha256::digest(&message));
            signed.signature = made.unwrap_or_default();
        }
        Assertion {
            id: self.0.id().to_vec(),
            json: signed.client_data,
            data: signed.authenticator_data,
            signature: signed.signature,
            handle: account.as_bytes().to_vec(),
        }
    }

    pub(crate) fn register(&self, challenge: &[u8]) -> Registration {
        let mut made = self.0.create(challenge, true);
        if let Some(key) = &self.1 {
            // `fmt`, `attStmt` and the name `authData`, then its length in one byte
            let (head, rest) = made.attestation_object.split_at(28);
            let data = rest.get(2..).unwrap_or_default();
            let data = data.strip_suffix(&self.0.cose()[..]).unwrap_or_default();
            // RFC 8230 4: kty 3, alg -257, n and e
            let cose = [
                &[0xa4, 1, 3, 3, 0x39, 1, 0, 0x20, 0x59, 1, 0][..],
                &key.n().as_ref().to_be_bytes_trimmed_vartime(),
                &[0x21, 0x43, 1, 0, 1],
            ]
            .concat();
            let length = u16::try_from(data.len() + cose.len()).unwrap_or(0);
            made.attestation_object = [head, &[0x59], &length.to_be_bytes(), data, &cose].concat();
        }
        Registration {
            id: self.0.id().to_vec(),
            json: made.client_data,
            object: made.attestation_object,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Registration {
    pub(crate) id: Vec<u8>,
    json: Vec<u8>,
    object: Vec<u8>,
}

impl Registration {
    pub(crate) fn body(&self) -> String {
        let id = ident_base::b64url_encode(&self.id);
        format!(
            r#"{{"id":"{id}","rawId":"{id}","type":"public-key","response":{{"clientDataJSON":"{}","attestationObject":"{}","transports":["internal"]}},"clientExtensionResults":{{}}}}"#,
            ident_base::b64url_encode(&self.json),
            ident_base::b64url_encode(&self.object),
        )
    }

    pub(crate) fn response(&self) -> Result<RegistrationResponse, String> {
        ok(RegistrationResponse::new(
            &self.id,
            &self.json,
            &self.object,
            &[Transport::Internal],
        ))
    }
}

fn object_of(domain: Domain) -> Result<Object, String> {
    match domain {
        Domain::Account(id) => Ok(Object::Account(id)),
        Domain::Passkeys => Ok(Object::Passkeys),
        Domain::Directory => Ok(Object::Directory),
        other => Err(format!("the operation asked for the object of {other:?}")),
    }
}

struct Objects<'a>(&'a Mem);

impl ident_base::Store<Key, Record> for Objects<'_> {
    type Error = String;

    fn load(&mut self, keys: &[Key], now: UnixTime) -> Result<Rows<Key, Record>, String> {
        let first = keys.first().ok_or("a load of no keys")?.domain();
        if keys.iter().any(|key| key.domain() != first) {
            return Err("a load of keys of more than one domain".to_owned());
        }
        let object = object_of(first)?;
        self.0
            .with_core(&object, |store| {
                ident_base::Store::<Key, Record>::load(&mut Framed::new(Lent(store)), keys, now)
            })
            .map_err(|e| format!("{e:?}"))
    }

    fn apply(
        &mut self,
        effect: &ident_base::Effect<Key, Record>,
        now: UnixTime,
    ) -> Result<Result<ident_base::Receipt, ident_base::Conflict<Key>>, String> {
        let object = object_of(ok(effect.domain(Key::domain))?)?;
        self.0
            .with_core(&object, |store| {
                ident_base::Store::<Key, Record>::apply(&mut Framed::new(Lent(store)), effect, now)
            })
            .map_err(|e| format!("{e:?}"))
    }
}

pub(crate) fn run<T: 'static>(mem: &Mem, step: Step<T>, e: &mut impl Entropy) -> Result<T, String> {
    let outcome = ok(step.drive(&mut Objects(mem), &mut |_: &BreachRange| None, e))?;
    let (verdict, followups, _) = outcome.into_parts();
    let new = |one: &Followup| matches!(one, Followup::Mail(mail) if mail.template() == MailTemplate::NewBrowser);
    if followups.iter().all(new) {
        Ok(verdict)
    } else {
        Err(format!("a followup: {followups:?}"))
    }
}

pub(crate) fn logged_in(
    mem: &Mem,
    core: &Core,
    setup: &SetupToken,
    browser: &BrowserToken,
    device: &mut Authenticator,
    t: u64,
) -> Result<LoggedIn, String> {
    let opened = ok(run(
        mem,
        core.setup(setup, founder("ada")?, browser, at(t)),
        &mut seeded(5),
    )?)?;
    let account = enrolled(mem, core, opened.token(), browser, device, t)??;
    login(mem, core, browser, device, &account, 2, t)
}

/// As `logged_in`, for somebody in `staff`, whom the clients of these tests let in.
pub(crate) fn staff_in(
    rig: &Rig,
    browser: &BrowserToken,
    device: &mut Authenticator,
    t: u64,
) -> Result<LoggedIn, String> {
    let live = logged_in(&rig.mem, &rig.core, &rig.setup, browser, device, t)?;
    join(rig, live.token(), live.token().account(), "staff", 4_090)?;
    Ok(live)
}

/// From no group into this one.
pub(crate) fn join(
    rig: &Rig,
    admin: &SessionToken,
    account: &AccountId,
    group: &str,
    seed: u64,
) -> Result<(), String> {
    let none = ok(Groups::new(Vec::new()))?;
    let groups = ok(Groups::new(vec![ok(Group::parse(group))?]))?;
    let now = rig.mem.clock();
    let step = rig.core.set_groups(admin, account, none, groups, now);
    ok(run(&rig.mem, step, &mut seeded(seed))?)?;
    Ok(())
}

pub(crate) fn founder(name: &str) -> Result<Founder, String> {
    Ok(Founder::new(
        ok(Username::parse(name))?,
        ok(Email::parse(&format!("{name}@example.org")))?,
        ok(FullName::parse("Ada"))?,
    ))
}

pub(crate) fn enrolled(
    mem: &Mem,
    core: &Core,
    enrol: &EnrolToken,
    browser: &BrowserToken,
    device: &Authenticator,
    t: u64,
) -> Result<Result<AccountId, String>, String> {
    let started = run(
        mem,
        core.enrol_passkey_start(enrol, browser, at(t)),
        &mut Fixed(CREATED.to_vec(), seeded(6)),
    )?;
    if let Err(refusal) = started {
        return Ok(Err(format!("{refusal:?}")));
    }
    let response = device.register(&CREATED).response()?;
    let enrolled = ok(run(
        mem,
        core.enrol_passkey_finish(
            enrol,
            response,
            ok(CredentialLabel::parse("Phone"))?,
            Older::Removed,
            browser,
            at(t),
        ),
        &mut seeded(7),
    )?)?;
    Ok(Ok(enrolled.account().clone()))
}

pub(crate) fn started(
    mem: &Mem,
    core: &Core,
    browser: &BrowserToken,
    round: u8,
    t: u64,
) -> Result<[u8; 32], String> {
    let challenge = [round; 32];
    let seed = 100_u64.saturating_add(u64::from(round).saturating_mul(2));
    ok(run(
        mem,
        core.passkey_start(browser, at(t)),
        &mut Fixed(challenge.to_vec(), seeded(seed)),
    )?)?;
    Ok(challenge)
}

pub(crate) fn twin(mem: &Mem) -> Mem {
    let twin = Mem::new();
    twin.now.set(mem.now.get());
    twin.core_objects.replace(mem.core_objects.borrow().clone());
    twin
}

#[derive(Clone)]
pub(crate) struct Assertion {
    pub(crate) id: Vec<u8>,
    pub(crate) json: Vec<u8>,
    pub(crate) data: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) handle: Vec<u8>,
}

impl Assertion {
    pub(crate) fn body(&self) -> String {
        let id = ident_base::b64url_encode(&self.id);
        format!(
            r#"{{"id":"{id}","rawId":"{id}","type":"public-key","response":{{"clientDataJSON":"{}","authenticatorData":"{}","signature":"{}","userHandle":"{}"}},"clientExtensionResults":{{}}}}"#,
            ident_base::b64url_encode(&self.json),
            ident_base::b64url_encode(&self.data),
            ident_base::b64url_encode(&self.signature),
            ident_base::b64url_encode(&self.handle),
        )
    }

    pub(crate) fn response(&self) -> Result<AuthenticationResponse, String> {
        ok(AuthenticationResponse::new(
            &self.id,
            &self.json,
            &self.data,
            &self.signature,
            Some(self.handle.as_slice()),
        ))
    }
}

pub(crate) fn login(
    mem: &Mem,
    core: &Core,
    browser: &BrowserToken,
    device: &mut Authenticator,
    account: &AccountId,
    round: u8,
    t: u64,
) -> Result<LoggedIn, String> {
    let challenge = started(mem, core, browser, round, t)?;
    let seed = 100_u64.saturating_add(u64::from(round).saturating_mul(2));
    let response = device.assert(&challenge, account).response()?;
    ok(run(
        mem,
        core.login_passkey(response, browser, None, at(t)),
        &mut seeded(seed.saturating_add(1)),
    )?)
}
