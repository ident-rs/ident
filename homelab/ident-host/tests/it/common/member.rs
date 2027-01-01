use http::Response;
use ident_accounts::{
    AccountId, Delivery, Email, FullName, Groups, Invitee, Key, LinkToken, Role, SessionToken,
    Username,
};
use ident_base::{Effect, Slot, Store as _};
use ident_host::{Object, run_followup};
use ident_testkit::seeded;
use serde::Deserialize;

use super::enrol::{FINISH, Jar, challenged, finish_of};
use super::passkey::{Authenticator, run};
use super::post::Mailed;
use super::site::Site;
use super::{Mem, Rig, block_on, deployed, ok};

pub(crate) const BY_CODE: &str = "/api/v1/recover/code";
pub(crate) const BY_EMAIL: &str = "/api/v1/recover/email";
pub(crate) const REDEEM: &str = "/api/v1/links/redeem";

pub(crate) struct Member {
    pub(crate) site: Site,
    pub(crate) jar: Jar,
    pub(crate) account: AccountId,
    pub(crate) codes: Vec<String>,
}

#[derive(Deserialize)]
struct Codes {
    codes: Vec<String>,
}

pub(crate) fn token_body(link: &LinkToken) -> String {
    format!(r#"{{"token":"{}"}}"#, link.display())
}

pub(crate) fn email_body(email: &str) -> String {
    format!(r#"{{"email":"{email}"}}"#)
}

pub(crate) fn code_body(who: &str, code: &str) -> String {
    format!(r#"{{"identifier":"{who}","code":"{code}"}}"#)
}

pub(crate) fn joined(
    rig: &Rig,
    admin: &SessionToken,
) -> Result<(AccountId, Jar, Vec<String>), String> {
    let (mem, core) = (&rig.mem, &rig.core);
    let bob = Invitee::new(
        ok(Username::parse("bob"))?,
        ok(Email::parse("bob@example.org"))?,
        ok(FullName::parse("Bob"))?,
        Role::Member,
        ok(Groups::new(Vec::new()))?,
    );
    let account = AccountId::generate(&mut seeded(699));
    let step = core.invite(admin, &account, bob, Delivery::Copy, mem.clock());
    let invited = ok(run(mem, step, &mut seeded(700))?)?;
    let link = invited.link().ok_or("no link to copy")?;
    let mut jar = Jar::default();
    let got = jar.send(rig, REDEEM, &token_body(link), 701)?;
    assert_eq!(got.status().as_u16(), 200);
    let device = Authenticator::named(b"the-members-credential");
    let made = device.register(&challenged(rig, &mut jar, 702)?);
    let got = jar.send(rig, FINISH, &finish_of("Phone", &made), 703)?;
    assert_eq!(got.status().as_u16(), 200);
    let Codes { codes } = ok(serde_json::from_slice(got.body()))?;
    Ok((invited.account().clone(), jar, codes))
}

impl Member {
    pub(crate) fn new() -> Result<Self, String> {
        let site = Site::new()?;
        let (account, jar, codes) = joined(&site.rig, site.first.token())?;
        site.rig.mem.post.open(&[1]);
        site.rig.mem.forget();
        Ok(Self {
            account,
            site,
            jar,
            codes,
        })
    }

    pub(crate) fn mem(&self) -> &Mem {
        &self.site.rig.mem
    }

    pub(crate) fn ask(&self, email: &str, seed: u64) -> Result<Response<Vec<u8>>, String> {
        Jar::default().send(&self.site.rig, BY_EMAIL, &email_body(email), seed)
    }

    pub(crate) fn disable(&self, seed: u64) -> Result<(), String> {
        let core = &self.site.rig.core;
        let step = core.disable(self.site.first.token(), &self.account, self.mem().clock());
        ok(run(self.mem(), step, &mut seeded(seed))?)?;
        self.mem().forget();
        Ok(())
    }

    pub(crate) fn hold(&self, seed: u64) -> Result<(), String> {
        let (now, key) = (self.mem().clock(), Key::Identity(self.account.clone()));
        let object = Object::Account(self.account.clone());
        self.mem().with_core(&object, |store| {
            let rows = ok(store.load(std::slice::from_ref(&key), now))?;
            let Some(Slot::Row(row)) = rows.get(&key) else {
                return Err("no account".to_owned());
            };
            let mut bytes = row.record().clone();
            let at = bytes.len().checked_sub(11).ok_or("short")?;
            *bytes.get_mut(at).ok_or("short")? = 3;
            let effect = Effect::updated(&mut seeded(seed), key.clone(), row, bytes, None);
            ok(ok(store.apply(&effect, now))?).map(|_| ())
        })
    }
}

pub(crate) fn run_later(mem: &Mem) -> Result<usize, String> {
    let left = mem.later.take();
    let count = left.len();
    let deployment = deployed()?;
    for work in left {
        block_on(work.run(mem, &deployment))?;
    }
    Ok(count)
}

pub(crate) fn mail_of(mem: &Mem) -> Result<Vec<Mailed>, String> {
    for sealed in mem.post.sealed() {
        ok(block_on(run_followup(mem, &deployed()?, &sealed))?)?;
    }
    mem.post.sent.take();
    Ok(mem.post.mailed.take())
}
