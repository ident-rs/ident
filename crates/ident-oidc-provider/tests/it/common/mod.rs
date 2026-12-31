use std::borrow::Borrow;
use std::error::Error;

use core::cell::RefCell;
use std::collections::BTreeMap;

use ident_base::{Effect, Entropy, UnixTime};
use ident_jose::{AnySigner, AnySigningKey, Jwk, Kid, SecretJwk, SigningAlg};
use ident_oidc_provider::{
    Commit, IssuerUrl, Key, KeyLead, KeyPurpose, Lifetimes, Provider, PublishedKey, Record,
    SigningKeys,
};
use ident_testkit::{MemStore, Seeded, vector};
use serde::Deserialize;

pub(crate) type Result<T = ()> = core::result::Result<T, Box<dyn Error>>;

pub(crate) const GOLDEN: &str = include_str!("../../golden/record.txt");

pub(crate) fn golden(name: &str) -> Result<Vec<u8>> {
    let hex = GOLDEN
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .ok_or_else(|| format!("no golden {name}"))?;
    Ok(ident_testkit::unhex(hex))
}

pub(crate) fn kind<T>(
    result: core::result::Result<T, ident_oidc_provider::Error>,
) -> Option<ident_oidc_provider::ErrorKind> {
    result.err().map(|e| e.kind())
}

#[derive(Deserialize)]
pub(crate) struct Discovery {
    pub(crate) id_token_signing_alg_values_supported: Vec<String>,
}

pub(crate) fn assert_members(text: &str, names: &[&str]) -> Result {
    let doc: BTreeMap<String, serde::de::IgnoredAny> = serde_json::from_str(text)?;
    let mut want = names.to_vec();
    want.sort_unstable();
    assert_eq!(doc.keys().map(String::as_str).collect::<Vec<_>>(), want);
    Ok(())
}

pub(crate) struct Held(pub(crate) Commit);

impl Borrow<Effect<Key, Record>> for Held {
    fn borrow(&self) -> &Effect<Key, Record> {
        self.0.effect()
    }
}

pub(crate) type Op<'a> = Box<dyn Fn(&mut MemStore<Key, Record>, &mut Seeded) -> Option<Held> + 'a>;

/// RFC 7515 A.2.
pub(crate) fn modulus() -> String {
    vector!("rfc7515/jws.json").string("a2-rs256-valid", "jwk.n")
}

pub(crate) fn text(members: &[&str]) -> Result<String> {
    let mut text = format!(r#"{{"kty":"RSA","n":"{}","e":"AQAB""#, modulus());
    for m in members {
        text.push(',');
        text.push_str(m);
    }
    text.push('}');
    Ok(text)
}

pub(crate) type Members = BTreeMap<String, String>;

#[derive(Deserialize)]
struct Thumbprints {
    cases: Vec<Thumbprint>,
}

#[derive(Deserialize)]
struct Thumbprint {
    id: String,
    jwk: Option<Members>,
    expect: Option<Expected>,
}

#[derive(Deserialize)]
struct Expected {
    out: Option<String>,
}

/// RFC 7638 3.1.
pub(crate) fn rfc7638() -> Result<(Members, String)> {
    let file: Thumbprints = serde_json::from_str(include_str!(
        "../../../../../vectors/rfc7638/thumbprint.json"
    ))?;
    let case = file
        .cases
        .into_iter()
        .find(|c| c.id == "s31-rsa")
        .ok_or("no s31-rsa case")?;
    let out = case.expect.and_then(|e| e.out).ok_or("no thumbprint")?;
    Ok((case.jwk.ok_or("no key")?, out))
}

pub(crate) fn kid_of(jwk: &Jwk) -> Kid {
    Kid::from_thumbprint(&jwk.thumbprint())
}

pub(crate) struct Pair {
    pub(crate) kid: Kid,
    pub(crate) public: Jwk,
    pub(crate) secret: Option<SecretJwk>,
}

pub(crate) const PRIVATE: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "priv"];

fn pair(members: &Members, alg: &str, secret: bool) -> Result<Pair> {
    let mut all = members.clone();
    for name in ["kid", "use"] {
        all.remove(name);
    }
    all.insert("alg".to_owned(), alg.to_owned());
    let mut public = all.clone();
    for name in PRIVATE {
        public.remove(name);
    }
    let kid = kid_of(&Jwk::decode(&serde_json::to_vec(&public)?)?);
    for map in [&mut all, &mut public] {
        map.insert("kid".to_owned(), kid.as_str().to_owned());
        map.insert("use".to_owned(), "sig".to_owned());
    }
    Ok(Pair {
        kid,
        public: Jwk::decode(&serde_json::to_vec(&public)?)?,
        secret: if secret {
            Some(SecretJwk::decode(&serde_json::to_vec(&all)?)?)
        } else {
            None
        },
    })
}

/// RFC 7520 3.4.
pub(crate) fn rsa_pair() -> Result<Pair> {
    pair(
        &serde_json::from_str::<Members>(&rig::private_jwk()?)?,
        "RS256",
        true,
    )
}

/// RFC 7515 A.2; nobody here holds its private half.
pub(crate) fn a2_pair() -> Result<Pair> {
    let text = text(&[])?;
    pair(&serde_json::from_str::<Members>(&text)?, "RS256", false)
}

/// RFC 7518 appendix C.
pub(crate) fn es_pair() -> Result<Pair> {
    let mut all: BTreeMap<String, Members> = serde_json::from_str(include_str!(
        "../../../../../vectors/node-interop/keys.json"
    ))?;
    pair(&all.remove("ES256").ok_or("no ES256 key")?, "ES256", true)
}

#[derive(Deserialize)]
struct Appendix {
    sections: Vec<Section>,
}

#[derive(Deserialize)]
struct Section {
    blocks: Vec<Block>,
}

#[derive(Deserialize)]
struct Block {
    json: Option<Printed>,
}

#[derive(Deserialize)]
struct Printed {
    jwk: Members,
}

/// RFC 9964 A.1.
pub(crate) fn rfc9964() -> Result<Members> {
    let file: Appendix = serde_json::from_str(include_str!(
        "../../../../../vectors/rfc9964/appendix-a.json"
    ))?;
    file.sections
        .into_iter()
        .flat_map(|section| section.blocks)
        .filter_map(|block| Some(block.json?.jwk))
        .find(|jwk| jwk.get("alg").is_some_and(|alg| alg == "ML-DSA-65"))
        .ok_or_else(|| "no ML-DSA-65 key".into())
}

pub(crate) fn mldsa_pair() -> Result<Pair> {
    pair(&rfc9964()?, "ML-DSA-65", true)
}

pub(crate) fn published(pair: &Pair, purpose: KeyPurpose) -> Result<PublishedKey> {
    Ok(PublishedKey::new(
        pair.public.clone(),
        purpose,
        KeyLead::Standard,
        UnixTime::new(0),
    )?)
}

pub(crate) fn synthetic(i: u8, purpose: KeyPurpose) -> Result<PublishedKey> {
    let mut n = [0xc3; 256];
    n[200] = i;
    n[255] = 0x01;
    let n = ident_base::b64url_encode(&n);
    let bare = format!(r#"{{"kty":"RSA","n":"{n}","e":"AQAB"}}"#);
    let kid = kid_of(&Jwk::decode(bare.as_bytes())?);
    let text = format!(
        r#"{{"kty":"RSA","n":"{n}","e":"AQAB","kid":"{}","alg":"RS256","use":"sig"}}"#,
        kid.as_str()
    );
    Ok(PublishedKey::new(
        Jwk::decode(text.as_bytes())?,
        purpose,
        KeyLead::Standard,
        UnixTime::new(0),
    )?)
}

/// The `AccessToken` key is the first, so a host that signs under the first key it holds fails every ID token.
pub(crate) fn keys() -> Result<SigningKeys> {
    Ok(SigningKeys::new(vec![
        published(&a2_pair()?, KeyPurpose::AccessToken)?,
        published(&rsa_pair()?, KeyPurpose::IdToken)?,
        published(&es_pair()?, KeyPurpose::IdToken)?,
    ])?)
}

pub(crate) fn lifetimes() -> Result<Lifetimes> {
    Ok(Lifetimes::builder()
        .code(60)
        .access_token(3_600)
        .id_token(600)
        .ticket(300)
        .refresh(86_400)
        .machine_token(240)
        .device_code(900)
        .build()?)
}

pub(crate) fn rs256_keys() -> Result<SigningKeys> {
    Ok(SigningKeys::new(vec![
        published(&a2_pair()?, KeyPurpose::AccessToken)?,
        published(&rsa_pair()?, KeyPurpose::IdToken)?,
    ])?)
}

pub(crate) fn provider(issuer: &str) -> Result<Provider> {
    provider_with(issuer, keys()?)
}

pub(crate) fn provider_with(issuer: &str, keys: SigningKeys) -> Result<Provider> {
    Ok(Provider::new(
        IssuerUrl::parse(issuer)?,
        lifetimes()?,
        keys,
    )?)
}

pub(crate) struct Host {
    ring: Vec<(Kid, AnySigningKey)>,
    asked: RefCell<Vec<(SigningAlg, Option<Kid>)>>,
}

impl Host {
    pub(crate) fn new() -> Result<Self> {
        let mut ring = Vec::new();
        for pair in [rsa_pair()?, es_pair()?, mldsa_pair()?] {
            let secret = pair.secret.as_ref().ok_or("no private half")?;
            ring.push((pair.kid.clone(), AnySigningKey::from_jwk(secret)?));
        }
        Ok(Self {
            ring,
            asked: RefCell::new(Vec::new()),
        })
    }

    pub(crate) fn asked(&self) -> Vec<(SigningAlg, Option<Kid>)> {
        self.asked.borrow().clone()
    }
}

impl AnySigner for Host {
    fn sign(
        &self,
        alg: SigningAlg,
        kid: Option<&Kid>,
        input: &[u8],
        e: &mut dyn Entropy,
    ) -> core::result::Result<Vec<u8>, ident_jose::Error> {
        self.asked.borrow_mut().push((alg, kid.cloned()));
        let (_, key) = self
            .ring
            .iter()
            .find(|(held, _)| Some(held) == kid)
            .ok_or_else(|| ident_jose::Error::from(ident_jose::ErrorKind::Signer))?;
        key.sign(alg, kid, input, e)
    }
}

pub(crate) mod rig {
    use http::{Method, Request, Response};
    use ident_base::{BrowserBinding, Effect, Secret, Store, UnixTime};
    use ident_jose::{
        AnySigner, AnySigningKey, Es256, Header, Kid, Rs256, SecretJwk, SigningAlg, Unsigned,
    };
    use ident_oidc_provider::{
        Acr, Admission, Amr, AuthnClaim, Browser, Client, ClientId, ConsentPolicy, Decision, Email,
        Generation, Grant, Group, IssuerUrl, Key, Name, NeedConsent, NeedLogin, Outcome, Pkce,
        Profile, Provider, Record, RedirectUri, Refresh, Registration, Scopes, Sid, SigningKeys,
        Step, Subject, SubjectState, Ticket, TokenAlg, Username, drive, register,
    };
    use ident_testkit::vectors::{Outcome as Checked, figures};
    use ident_testkit::{MemStore, Seeded, seeded};

    use super::Result;

    pub(crate) const NOW: UnixTime = UnixTime::new(1_700_000_000);
    pub(crate) const ISSUER: &str = "https://op.example";
    pub(crate) const CLIENT: &str = "s6BhdRkqt3";
    pub(crate) const CB: &str = "https://app.example/cb";
    pub(crate) const GENERATION: Generation = Generation::new(7);

    pub(crate) fn profile() -> Result<Profile> {
        profile_of("a@example.org", true)
    }

    pub(crate) fn profile_of(email: &str, verified: bool) -> Result<Profile> {
        Ok(Profile::new(
            Username::parse("alice")?,
            Email::parse(email)?,
            verified,
            Name::parse("Alice Liddell")?,
            vec![Group::parse("staff")?, Group::parse("admin")?],
        )?)
    }

    pub(crate) fn state(generation: Generation, active: bool) -> Result<SubjectState> {
        Ok(SubjectState::new(generation, active, profile()?))
    }

    pub(crate) fn session_claim(sub: &str, at: u64, generation: Generation) -> Result<AuthnClaim> {
        Ok(
            AuthnClaim::new(Subject::parse(sub)?, UnixTime::new(at), generation).with_session(
                Sid::parse("sid-1")?,
                Acr::parse("https://ident.rs/acr/pwd")?,
                vec![Amr::parse("pwd")?, Amr::parse("mfa")?],
            )?,
        )
    }

    pub(crate) fn active() -> Result<SubjectState> {
        state(GENERATION, true)
    }

    /// RFC 7636 appendix B.
    pub(crate) fn challenge() -> String {
        ident_testkit::vector!("rfc7636/pkce.json").string("b-valid", "challenge")
    }

    pub(crate) fn query(set: &[(&str, &str)], drop: &[&str]) -> Result<String> {
        let challenge = challenge();
        let mut params = vec![
            ("response_type", "code"),
            ("client_id", CLIENT),
            ("redirect_uri", CB),
            ("scope", "openid"),
            ("state", "xyz"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        params.retain(|(n, _)| !drop.contains(n) && !set.iter().any(|(s, _)| s == n));
        params.extend_from_slice(set);
        Ok(ident_testkit::form::query(&params))
    }

    pub(crate) struct NoSign;

    impl AnySigner for NoSign {
        fn sign(
            &self,
            _: SigningAlg,
            _: Option<&Kid>,
            _: &[u8],
            _: &mut dyn ident_base::Entropy,
        ) -> core::result::Result<Vec<u8>, ident_jose::Error> {
            Err(ident_jose::ErrorKind::Signer.into())
        }
    }

    pub(crate) fn kid() -> Result<String> {
        Ok(super::rsa_pair()?.kid.as_str().to_owned())
    }

    pub(crate) fn es_kid() -> Result<String> {
        Ok(super::es_pair()?.kid.as_str().to_owned())
    }

    /// RFC 7520 3.4.
    pub(crate) fn private_jwk() -> Result<String> {
        let mut found = None;
        let tally = figures(
            ident_testkit::vector!("rfc7520/jwk.json"),
            1,
            |example, _| {
                if example.example == "3.4" {
                    found = example
                        .figures
                        .last()
                        .and_then(|f| f.json.as_ref())
                        .map(|j| j.text().to_owned());
                }
                Checked::Checked
            },
        );
        assert_eq!(tally.checked(), tally.total());
        found.ok_or_else(|| "no 3.4 key".into())
    }

    pub(crate) fn signed(payload: &str) -> Result<String> {
        signed_with(&kid()?, payload)
    }

    pub(crate) fn signed_es(payload: &str) -> Result<String> {
        let pair = super::es_pair()?;
        let key = AnySigningKey::from_jwk(&pair.secret.ok_or("no private half")?)?;
        let header = Header::<Es256>::new().with_kid(pair.kid);
        Ok(Unsigned::<Es256>::jws(header, payload.as_bytes())?
            .sign(&key)?
            .as_str()
            .to_owned())
    }

    pub(crate) fn signed_with(kid: &str, payload: &str) -> Result<String> {
        let key = SecretJwk::decode(private_jwk()?.as_bytes())?.signing_key::<Rs256>()?;
        let header = Header::new().with_kid(Kid::new(kid)?);
        let token = Unsigned::<Rs256>::jws(header, payload.as_bytes())?
            .sign_blinded(&key, &mut seeded(77))?;
        Ok(token.as_str().to_owned())
    }

    pub(crate) fn hint(sub: &str) -> Result<String> {
        signed(&format!(
            r#"{{"iss":"{ISSUER}","sub":"{sub}","aud":"{CLIENT}","exp":1000,"iat":900}}"#
        ))
    }

    pub(crate) fn browser(authn: Option<(&str, u64)>) -> Result<Browser> {
        Ok(Browser::new(
            BrowserBinding::from(&Secret::new([7; 32])),
            claim(authn)?,
        ))
    }

    pub(crate) fn other_browser() -> Browser {
        Browser::new(BrowserBinding::from(&Secret::new([8; 32])), None)
    }

    pub(crate) fn claim(authn: Option<(&str, u64)>) -> Result<Option<AuthnClaim>> {
        claim_under(authn, GENERATION)
    }

    pub(crate) fn claim_under(
        authn: Option<(&str, u64)>,
        generation: Generation,
    ) -> Result<Option<AuthnClaim>> {
        authn
            .map(|(sub, at)| {
                Ok(AuthnClaim::new(
                    Subject::parse(sub)?,
                    UnixTime::new(at),
                    generation,
                ))
            })
            .transpose()
    }

    pub(crate) fn browser_under(
        authn: Option<(&str, u64)>,
        generation: Generation,
    ) -> Result<Browser> {
        Ok(Browser::new(
            BrowserBinding::from(&Secret::new([7; 32])),
            claim_under(authn, generation)?,
        ))
    }

    pub(crate) fn apply(store: &mut MemStore<Key, Record>, effect: &Effect<Key, Record>) -> Result {
        store
            .apply(effect, NOW)
            .map_err(|e| format!("{e:?}"))?
            .map_err(|c| format!("{c:?}"))?;
        Ok(())
    }

    pub(crate) struct Rig {
        pub(crate) provider: Provider,
        pub(crate) store: MemStore<Key, Record>,
        pub(crate) entropy: Seeded,
    }

    impl Rig {
        pub(crate) fn new() -> Result<Self> {
            Self::with_keys(super::keys()?)
        }

        pub(crate) fn with_keys(keys: SigningKeys) -> Result<Self> {
            Ok(Self {
                provider: Provider::new(IssuerUrl::parse(ISSUER)?, super::lifetimes()?, keys)?,
                store: MemStore::new(),
                entropy: seeded(1),
            })
        }

        pub(crate) fn apply(&mut self, effect: &Effect<Key, Record>) -> Result {
            apply(&mut self.store, effect)
        }

        pub(crate) fn add(&mut self, client: Client) -> Result {
            let effect = register(client, &mut self.entropy);
            self.apply(&effect)
        }

        pub(crate) fn put(&mut self, key: Key, record: Record) -> Result {
            let expiry = record.expiry();
            let effect = Effect::created(&mut self.entropy, key, record, expiry);
            self.apply(&effect)
        }

        pub(crate) fn remove(&mut self, key: Key) -> Result {
            let effect = Effect::builder(&mut self.entropy)
                .consume(key)
                .build()
                .map_err(|e| format!("{e:?}"))?;
            self.apply(&effect)
        }

        pub(crate) fn confidential(
            &mut self,
            id: &str,
            uris: &[&str],
            pkce: Pkce,
            consent: ConsentPolicy,
            refresh: Refresh,
        ) -> Result {
            let (client, _) = Client::confidential(
                registration(id, uris, refresh)?,
                pkce,
                consent,
                &mut self.entropy,
            );
            self.add(client)
        }

        pub(crate) fn public(&mut self, id: &str, uris: &[&str]) -> Result {
            self.add(Client::public(registration(id, uris, Refresh::Denied)?))
        }

        pub(crate) fn run(&mut self, step: Step, now: UnixTime) -> Result<Outcome> {
            let state = active()?;
            drive(
                step,
                &mut self.store,
                &NoSign,
                &mut |_| Some(state.clone()),
                now,
                &mut self.entropy,
            )
            .map_err(|e| format!("{e:?}").into())
        }

        pub(crate) fn get(&mut self, query: &str, b: &Browser, now: UnixTime) -> Result<Outcome> {
            let r = Request::builder()
                .method(Method::GET)
                .uri(format!("{ISSUER}/authorize?{query}"))
                .body(Vec::new())?;
            let step = self.provider.authorize(&r, b, now);
            self.run(step, now)
        }

        pub(crate) fn post(&mut self, form: &str, b: &Browser, now: UnixTime) -> Result<Outcome> {
            let r = Request::builder()
                .method(Method::POST)
                .uri(format!("{ISSUER}/authorize"))
                .body(form.as_bytes().to_vec())?;
            let step = self.provider.authorize(&r, b, now);
            self.run(step, now)
        }

        pub(crate) fn resume(
            &mut self,
            t: &Ticket,
            b: &Browser,
            d: Decision,
            now: UnixTime,
        ) -> Result<Outcome> {
            let step = self.provider.resume(t, b, d, now);
            self.run(step, now)
        }

        pub(crate) fn rows(&self, now: UnixTime) -> std::collections::BTreeMap<Key, Record> {
            self.store.contents(now)
        }
    }

    pub(crate) fn registration(id: &str, uris: &[&str], refresh: Refresh) -> Result<Registration> {
        registration_alg(id, uris, refresh, TokenAlg::Rs256)
    }

    pub(crate) fn registration_alg(
        id: &str,
        uris: &[&str],
        refresh: Refresh,
        alg: TokenAlg,
    ) -> Result<Registration> {
        registration_for(id, uris, refresh, alg, Admission::EVERYBODY)
    }

    pub(crate) fn registration_for(
        id: &str,
        uris: &[&str],
        refresh: Refresh,
        alg: TokenAlg,
        admission: Admission,
    ) -> Result<Registration> {
        Ok(Registration::new(
            ClientId::parse(id)?,
            uris.iter()
                .map(|u| RedirectUri::parse(u))
                .collect::<core::result::Result<_, ident_oidc_provider::Error>>()?,
            refresh,
            alg,
            admission,
        )?)
    }

    pub(crate) fn login(outcome: Outcome) -> Result<NeedLogin> {
        match outcome {
            Outcome::NeedLogin(n) => Ok(n),
            other => Err(format!("not a login: {other:?}").into()),
        }
    }

    pub(crate) fn consent(outcome: Outcome) -> Result<NeedConsent> {
        match outcome {
            Outcome::NeedConsent(n) => Ok(n),
            other => Err(format!("not a consent: {other:?}").into()),
        }
    }

    pub(crate) fn logged_in(sub: &str, at: u64) -> Result<Decision> {
        Ok(Decision::LoggedIn(
            claim(Some((sub, at)))?.ok_or("no claim")?,
        ))
    }

    pub(crate) fn grant(scopes: &str, until: Option<u64>) -> Result<Decision> {
        let scopes = Scopes::parse(scopes)?;
        Ok(Decision::Consented(Grant::new(
            scopes,
            until.map(UnixTime::new),
        )))
    }

    pub(crate) fn code_at(status: u16, outcome: Outcome) -> Result {
        let r = redirect(outcome)?;
        assert_eq!(
            (r.status, r.to.as_str(), r.names()),
            (status, CB, vec!["code", "state", "iss"])
        );
        assert_eq!(r.param("state"), Some("xyz"));
        assert_eq!(r.param("iss"), Some(ISSUER));
        Ok(())
    }

    pub(crate) fn code_of(outcome: Outcome) -> Result<String> {
        let code = redirect(outcome)?.param("code").map(str::to_owned);
        code.ok_or_else(|| "no code".into())
    }

    pub(crate) fn flipped(token: &str) -> Result<String> {
        let (body, signature) = token.rsplit_once('.').ok_or("compact")?;
        let first = if signature.starts_with('A') { "B" } else { "A" };
        let rest = signature.get(1..).ok_or("no signature")?;
        Ok(format!("{body}.{first}{rest}"))
    }

    pub(crate) fn response(outcome: Outcome) -> Result<Response<Vec<u8>>> {
        match outcome {
            Outcome::Respond(r) => Ok(r),
            other => Err(format!("not a response: {other:?}").into()),
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct Redirect {
        pub(crate) status: u16,
        pub(crate) to: String,
        pub(crate) params: Vec<(String, String)>,
    }

    impl Redirect {
        pub(crate) fn param(&self, name: &str) -> Option<&str> {
            self.params
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        }

        pub(crate) fn names(&self) -> Vec<&str> {
            self.params.iter().map(|(n, _)| n.as_str()).collect()
        }
    }

    pub(crate) fn redirect(outcome: Outcome) -> Result<Redirect> {
        let r = response(outcome)?;
        let location = r
            .headers()
            .get(http::header::LOCATION)
            .ok_or("no Location")?
            .to_str()?
            .to_owned();
        let (to, query) = location.split_once('?').unwrap_or((&location, ""));
        let params = query
            .split('&')
            .filter(|f| !f.is_empty())
            .map(|f| {
                let (n, v) = f.split_once('=').unwrap_or((f, ""));
                Ok((n.to_owned(), decode(v)?))
            })
            .collect::<Result<_>>()?;
        Ok(Redirect {
            status: r.status().as_u16(),
            to: to.to_owned(),
            params,
        })
    }

    fn decode(text: &str) -> Result<String> {
        let mut out = Vec::new();
        let mut bytes = text.bytes();
        while let Some(b) = bytes.next() {
            if b == b'%' {
                let hi = bytes.next().ok_or("short escape")?;
                let lo = bytes.next().ok_or("short escape")?;
                out.push(u8::from_str_radix(
                    &format!("{}{}", char::from(hi), char::from(lo)),
                    16,
                )?);
            } else {
                out.push(b);
            }
        }
        Ok(String::from_utf8(out)?)
    }

    pub(crate) fn error(outcome: Outcome, state: Option<&str>) -> Result<String> {
        error_at(302, outcome, state)
    }

    pub(crate) fn resumed_error(outcome: Outcome, state: Option<&str>) -> Result<String> {
        error_at(303, outcome, state)
    }

    fn error_at(status: u16, outcome: Outcome, state: Option<&str>) -> Result<String> {
        let r = redirect(outcome)?;
        assert_eq!(r.status, status);
        assert_eq!(r.to, CB);
        let mut want = vec!["error"];
        want.extend(state.map(|_| "state"));
        want.push("iss");
        assert_eq!(r.names(), want);
        assert_eq!(r.param("state"), state);
        assert_eq!(r.param("iss"), Some(ISSUER));
        Ok(r.param("error").ok_or("no error")?.to_owned())
    }
}
