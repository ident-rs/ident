use std::collections::BTreeMap;

use http::Response;
use http::header::SET_COOKIE;
use ident_accounts::{
    AccountId, BROWSER_COOKIE, BrowserToken, ENROL_COOKIE, EnrolToken, Key, LinkToken, Record,
};
use ident_base::{Effect, Secret, Store, b64url_encode};
use ident_host::Object;
use ident_testkit::seeded;
use serde::Deserialize;

use super::passkey::Registration;
use super::setup::{SETUP, body_of, post, served};
use super::{Rig, T0, at, ok};

pub(crate) const START: &str = "/api/v1/enrol/passkey/start";
pub(crate) const FINISH: &str = "/api/v1/enrol/passkey/finish";
pub(crate) const CLEARED: &str =
    "__Host-ident-enrol=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0";

#[derive(Clone, Default)]
pub(crate) struct Jar(BTreeMap<String, String>);

impl Jar {
    pub(crate) fn names(&self) -> Vec<&str> {
        self.0.keys().map(String::as_str).collect()
    }

    pub(crate) fn value(&self, name: &str) -> Result<&str, String> {
        let held = self.0.get(name).map(String::as_str);
        held.ok_or_else(|| format!("the browser holds no {name}"))
    }

    pub(crate) fn set(&mut self, name: &str, value: &str) {
        self.0.insert(name.to_owned(), value.to_owned());
    }

    pub(crate) fn enrol(&self) -> Result<EnrolToken, String> {
        ok(EnrolToken::parse(self.value(ENROL_COOKIE)?))
    }

    pub(crate) fn browser(&self) -> Result<BrowserToken, String> {
        ok(BrowserToken::parse(self.value(BROWSER_COOKIE)?))
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        let pairs: Vec<String> = self.0.iter().map(|(k, v)| format!("{k}={v}")).collect();
        if pairs.is_empty() {
            Vec::new()
        } else {
            vec![pairs.join("; ")]
        }
    }

    pub(crate) fn keep(&mut self, response: &Response<Vec<u8>>) -> Result<(), String> {
        for line in response.headers().get_all(SET_COOKIE) {
            let line = ok(line.to_str())?;
            let (pair, attributes) = line.split_once(';').ok_or("a cookie of no attribute")?;
            let (name, value) = pair.split_once('=').ok_or("a cookie of no name")?;
            if attributes.ends_with("Max-Age=0") {
                self.0.remove(name);
            } else {
                self.set(name, value);
            }
        }
        Ok(())
    }

    /// A `seed` serves one request: a second would reuse the ids of its effects.
    pub(crate) fn send(
        &mut self,
        rig: &Rig,
        path: &str,
        body: &str,
        seed: u64,
    ) -> Result<Response<Vec<u8>>, String> {
        rig.mem.seed.set(seed);
        let got = served(
            &rig.mem,
            &rig.core,
            post(path, body.as_bytes(), &self.lines())?,
        )?;
        self.keep(&got)?;
        Ok(got)
    }
}

pub(crate) fn opened(seed: u64) -> Result<(Rig, Jar), String> {
    let rig = Rig::new()?;
    rig.mem.now.set(T0);
    let mut jar = Jar::default();
    let got = jar.send(&rig, SETUP, &body_of(&rig.setup, "ada"), seed)?;
    assert_eq!(got.status().as_u16(), 200);
    rig.mem.forget();
    Ok((rig, jar))
}

#[derive(Deserialize)]
pub(crate) struct Offer {
    pub(crate) challenge: String,
    user: Option<User>,
}

#[derive(Deserialize)]
struct User {
    id: String,
}

impl Offer {
    pub(crate) fn read(body: &[u8]) -> Result<Self, String> {
        ok(serde_json::from_slice(body))
    }

    pub(crate) fn bytes(&self) -> Result<Vec<u8>, String> {
        ok(ident_base::b64url_decode(&self.challenge))
    }

    pub(crate) fn account(&self) -> Result<AccountId, String> {
        let user = self.user.as_ref().ok_or("the options name no user")?;
        ok(AccountId::parse(&user.id))
    }
}

pub(crate) fn challenged(rig: &Rig, jar: &mut Jar, seed: u64) -> Result<Vec<u8>, String> {
    let got = jar.send(rig, START, "{}", seed)?;
    assert_eq!(got.status().as_u16(), 200, "the start under {seed}");
    Offer::read(got.body())?.bytes()
}

pub(crate) fn finish_of(label: &str, registration: &Registration) -> String {
    format!(
        r#"{{"label":"{label}","response":{}}}"#,
        registration.body()
    )
}

pub(crate) fn link_of(account: &AccountId, secret: [u8; 32]) -> Result<LinkToken, String> {
    let text = format!("{account}.{}", b64url_encode(&secret));
    ok(LinkToken::parse(&text))
}

pub(crate) fn linked(
    rig: &Rig,
    account: &AccountId,
    secret: [u8; 32],
    cause: u8,
    seed: u64,
) -> Result<LinkToken, String> {
    let key = Key::Link(account.clone(), Secret::new(secret).digest());
    let row = [&[1, 5, cause][..], &1_u64.to_be_bytes(), &T0.to_be_bytes()].concat();
    planted(rig, account, key, row, seed)?;
    link_of(account, secret)
}

pub(crate) fn planted(
    rig: &Rig,
    account: &AccountId,
    key: Key,
    row: Vec<u8>,
    seed: u64,
) -> Result<(), String> {
    ok(Record::decode(&row))?;
    let effect = Effect::created(&mut seeded(seed), key, row, None);
    let object = Object::Account(account.clone());
    ok(ok(rig
        .mem
        .with_core(&object, |store| store.apply(&effect, at(T0))))?)?;
    Ok(())
}
