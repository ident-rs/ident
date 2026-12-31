use std::error::Error as StdError;

use http::{Method, Request, Response, StatusCode};
use ident_base::{
    BrowserBinding, Effect, Entropy, Guard, Receipt, Row, Rows, Secret, Slot, Store, UnixTime,
    Version,
};
use ident_jose::{AnySigner, Jwk, Kid, SigningAlg};
use ident_testkit::{MemStore, Seeded, seeded, vector};

use crate::admission::Admission;
use crate::alg::{KeyLead, KeyPurpose, PublishedKey, TokenAlg};
use crate::client::{Client, Registration, client_key, register};
use crate::interaction::{AuthnClaim, Browser};
use crate::issuer::IssuerUrl;
use crate::keys::SigningKeys;
use crate::lifetimes::Lifetimes;
use crate::names::{ClientId, Subject};
use crate::profile::{Acr, Amr, Email, Group, Name, Profile, Sid, Username};
use crate::provider::Provider;
use crate::record::{ConsentPolicy, Key, Pkce, Record, Refresh};
use crate::step::{Commit, Outcome, Step, drive};
use crate::subject::{Generation, SubjectState};
use crate::uri::RedirectUri;

pub(crate) type Result<T = ()> = core::result::Result<T, Box<dyn StdError>>;

pub(crate) type Shape = (StatusCode, Vec<(String, String)>, Vec<u8>);

pub(crate) fn shape(response: &Response<Vec<u8>>) -> Shape {
    let mut headers: Vec<_> = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    headers.sort();
    (response.status(), headers, response.body().clone())
}

pub(crate) fn answered(step: Step) -> Result<Shape> {
    match step {
        Step::Done(Outcome::Respond(response)) => Ok(shape(&response)),
        other => Err(format!("not an answer: {other:?}").into()),
    }
}

pub(crate) const NOW: UnixTime = UnixTime::new(1_700_000_000);
pub(crate) const GENERATION: Generation = Generation::new(7);
pub(crate) const CB: &str = "https://app.example/cb";
pub(crate) const PAIR: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

pub(crate) fn profile() -> Result<Profile> {
    Ok(Profile::new(
        Username::parse("alice")?,
        Email::parse("a@example.org")?,
        true,
        Name::parse("Alice")?,
        vec![Group::parse("staff")?, Group::parse("admin")?],
    )?)
}

pub(crate) fn active() -> Result<SubjectState> {
    Ok(SubjectState::new(GENERATION, true, profile()?))
}

struct NoSign;

impl AnySigner for NoSign {
    fn sign(
        &self,
        _: SigningAlg,
        _: Option<&Kid>,
        _: &[u8],
        _: &mut dyn Entropy,
    ) -> core::result::Result<Vec<u8>, ident_jose::Error> {
        Err(ident_jose::ErrorKind::Signer.into())
    }
}

pub(crate) fn rsa(n: &str, purpose: KeyPurpose) -> Result<PublishedKey> {
    let bare = format!(r#"{{"kty":"RSA","use":"sig","alg":"RS256","n":"{n}","e":"AQAB"}}"#);
    let kid = Kid::from_thumbprint(&Jwk::decode(bare.as_bytes())?.thumbprint());
    let text = format!(
        r#"{{"kty":"RSA","kid":"{}","use":"sig","alg":"RS256","n":"{n}","e":"AQAB"}}"#,
        kid.as_str()
    );
    Ok(PublishedKey::new(
        Jwk::decode(text.as_bytes())?,
        purpose,
        KeyLead::Standard,
        UnixTime::new(0),
    )?)
}

/// RFC 7515 A.2 and RFC 7638 3.1.
pub(crate) fn keys() -> Result<SigningKeys> {
    let id = vector!("rfc7515/jws.json").string("a2-rs256-valid", "jwk.n");
    let access = vector!("rfc7638/thumbprint.json").string("s31-rsa", "jwk.n");
    Ok(SigningKeys::new(vec![
        rsa(&access, KeyPurpose::AccessToken)?,
        rsa(&id, KeyPurpose::IdToken)?,
    ])?)
}

pub(crate) fn apply(
    store: &mut MemStore<Key, Record>,
    effect: &Effect<Key, Record>,
) -> Result<Receipt> {
    Ok(store
        .apply(effect, NOW)
        .map_err(|e| format!("{e:?}"))?
        .map_err(|c| format!("{c:?}"))?)
}

pub(crate) fn row(record: Record) -> Row<Record> {
    Row::new(record, Version::new(1))
}

pub(crate) fn resume(step: Step, rows: Rows<Key, Record>, e: &mut impl Entropy) -> Result<Step> {
    let Step::Load(load) = step else {
        return Err(format!("not a load: {step:?}").into());
    };
    Ok(load.resume(rows, e))
}

pub(crate) struct Rig {
    pub(crate) provider: Provider,
    pub(crate) store: MemStore<Key, Record>,
    pub(crate) entropy: Seeded,
}

impl Rig {
    pub(crate) fn new() -> Result<Self> {
        let lifetimes = Lifetimes::builder()
            .code(60)
            .access_token(3_600)
            .id_token(600)
            .ticket(300)
            .refresh(86_400)
            .machine_token(240)
            .device_code(900)
            .build()?;
        Ok(Self {
            provider: Provider::new(IssuerUrl::parse("https://op.example")?, lifetimes, keys()?)?,
            store: MemStore::new(),
            entropy: seeded(1),
        })
    }

    pub(crate) fn client(
        &mut self,
        id: &str,
        confidential: Option<(Pkce, ConsentPolicy)>,
        refresh: Refresh,
    ) -> Result {
        let r = Registration::new(
            ClientId::parse(id)?,
            vec![RedirectUri::parse(CB)?],
            refresh,
            TokenAlg::Rs256,
            Admission::EVERYBODY,
        )?;
        let client = match confidential {
            Some((pkce, consent)) => Client::confidential(r, pkce, consent, &mut self.entropy).0,
            None => Client::public(r),
        };
        apply(&mut self.store, &register(client, &mut self.entropy))?;
        Ok(())
    }

    pub(crate) fn add(&mut self, key: Key, record: Record) -> Result {
        let expiry = record.expiry();
        apply(
            &mut self.store,
            &Effect::created(&mut self.entropy, key, record, expiry),
        )?;
        Ok(())
    }

    pub(crate) fn client_row(&self, id: &str) -> Result<Row<Record>> {
        let record = self
            .rows()
            .remove(&client_key(&ClientId::parse(id)?))
            .ok_or("no client")?;
        Ok(row(record))
    }

    pub(crate) fn run(&mut self, step: Step) -> Result<Outcome> {
        let state = active()?;
        drive(
            step,
            &mut self.store,
            &NoSign,
            &mut |_| Some(state.clone()),
            NOW,
            &mut self.entropy,
        )
        .map_err(|e| format!("{e:?}").into())
    }

    pub(crate) fn request(&self, query: &str) -> Result<Request<Vec<u8>>> {
        Ok(Request::builder()
            .method(Method::GET)
            .uri(format!("https://op.example/authorize?{query}"))
            .body(Vec::new())?)
    }

    pub(crate) fn authorize(&mut self, query: &str, b: &Browser) -> Result<Outcome> {
        let step = self.provider.authorize(&self.request(query)?, b, NOW);
        self.run(step)
    }

    pub(crate) fn commit(&mut self, mut step: Step) -> Result<Commit> {
        loop {
            step = match step {
                Step::Load(load) => {
                    let rows = self
                        .store
                        .load(load.keys(), NOW)
                        .map_err(|e| format!("{e:?}"))?;
                    load.resume(rows, &mut self.entropy)
                }
                Step::Commit(commit) => return Ok(commit),
                other => return Err(format!("not a commit: {other:?}").into()),
            };
        }
    }

    pub(crate) fn version(&mut self, key: Key) -> Result<Option<Version>> {
        let rows = self.store.load(&[key], NOW).map_err(|e| format!("{e:?}"))?;
        Ok(match rows.get(&key) {
            Some(Slot::Row(row)) => Some(row.version()),
            _ => None,
        })
    }

    pub(crate) fn rows(&self) -> std::collections::BTreeMap<Key, Record> {
        self.store.contents(NOW)
    }
}

pub(crate) fn session_browser(at: u64) -> Result<Browser> {
    let claim = AuthnClaim::new(Subject::parse("alice")?, UnixTime::new(at), GENERATION)
        .with_session(
            Sid::parse("sid-1")?,
            Acr::parse("https://ident.rs/acr/pwd")?,
            vec![Amr::parse("pwd")?, Amr::parse("mfa")?],
        )?;
    Ok(Browser::new(
        BrowserBinding::from(&Secret::new([7; 32])),
        Some(claim),
    ))
}

pub(crate) fn browser(authn: Option<(&str, u64)>) -> Result<Browser> {
    let claim = authn
        .map(|(sub, at)| {
            Ok::<_, crate::error::Error>(AuthnClaim::new(
                Subject::parse(sub)?,
                UnixTime::new(at),
                GENERATION,
            ))
        })
        .transpose()?;
    Ok(Browser::new(
        BrowserBinding::from(&Secret::new([7; 32])),
        claim,
    ))
}

pub(crate) fn query(set: &[(&str, &str)]) -> String {
    let mut params = vec![
        ("response_type", "code"),
        ("client_id", "c"),
        ("redirect_uri", CB),
        ("scope", "openid"),
        ("state", "xyz"),
        ("code_challenge", PAIR),
        ("code_challenge_method", "S256"),
    ];
    params.retain(|(n, _)| !set.iter().any(|(s, _)| s == n));
    params.extend_from_slice(set);
    ident_testkit::form::query(&params)
}

pub(crate) fn guards(commit: &Commit) -> Vec<Guard<Key>> {
    commit
        .effect()
        .guards()
        .map(|g| match g {
            Guard::Consume(k) => Guard::Consume(*k),
            Guard::Unchanged(k, v) => Guard::Unchanged(*k, v),
            _ => Guard::Absent(**g.key()),
        })
        .collect()
}
