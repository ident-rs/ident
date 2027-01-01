use http::{Request, Response};
use ident_accounts::{BrowserToken, LoggedIn, SessionId, Visit};
use ident_base::{Effect, Store};
use ident_host::Object;
use ident_testkit::seeded;

use super::passkey::{Authenticator, enrolled, founder, logged_in, login, relinked, run};
use super::setup::{JSON, OWN, sent, served};
use super::{Mem, Rig, Shape, T0, at, browser_cookie, ok, request, shape};

pub(crate) fn json(body: String) -> Shape {
    let lines = [("content-type", JSON), ("cache-control", "no-store")];
    let lines = lines.map(|(name, value)| (name.to_owned(), value.as_bytes().to_vec()));
    (200, lines.to_vec(), body.into_bytes())
}

pub(crate) struct Site {
    pub(crate) rig: Rig,
    pub(crate) browser: BrowserToken,
    pub(crate) device: Authenticator,
    pub(crate) first: LoggedIn,
    pub(crate) second: LoggedIn,
}

impl Site {
    pub(crate) fn new() -> Result<Self, String> {
        let rig = Rig::new()?;
        let browser = BrowserToken::generate(&mut seeded(7));
        let mut device = Authenticator::new();
        let (mem, core) = (&rig.mem, &rig.core);
        let first = logged_in(mem, core, &rig.setup, &browser, &mut device, T0)?;
        let account = first.context().account();
        let second = login(mem, core, &browser, &mut device, account, 3, T0 + 1)?;
        Ok(Self {
            rig,
            browser,
            device,
            first,
            second,
        })
    }

    pub(crate) fn home(&self) -> Object {
        Object::Account(self.first.context().account().clone())
    }

    pub(crate) fn cookies(&self, live: &LoggedIn) -> Vec<String> {
        vec![browser_cookie(7), self.rig.session_cookie(live.token())]
    }

    pub(crate) fn send(
        &self,
        request: Request<Vec<u8>>,
        seed: u64,
    ) -> Result<Response<Vec<u8>>, String> {
        self.rig.mem.seed.set(seed);
        self.rig.mem.forget();
        served(&self.rig.mem, &self.rig.core, request)
    }

    pub(crate) fn get(&self, path: &str, live: &LoggedIn, seed: u64) -> Result<Shape, String> {
        let request = request("GET", &format!("{OWN}{path}"), &self.cookies(live))?;
        Ok(shape(&self.send(request, seed)?))
    }

    pub(crate) fn delete(&self, path: &str, live: &LoggedIn, seed: u64) -> Result<Shape, String> {
        let request = sent("DELETE", path, &[OWN], &[], b"", &self.cookies(live))?;
        Ok(shape(&self.send(request, seed)?))
    }

    pub(crate) fn alive(&self, live: &LoggedIn, seed: u64) -> Result<Option<SessionId>, String> {
        let step = self.rig.core.visit(live.token(), self.rig.mem.clock());
        match run(&self.rig.mem, step, &mut seeded(seed))? {
            Visit::Session(session) => Ok(Some(session.id().clone())),
            Visit::Anonymous => Ok(None),
            other => Err(format!("{other:?}")),
        }
    }

    pub(crate) fn other(&self) -> Result<(LoggedIn, Authenticator), String> {
        let (mem, (core, setup)) = (Mem::new(), relinked()?);
        let mut device = Authenticator::named(b"another-credential");
        let step = core.setup(&setup, founder("bob")?, &self.browser, at(T0));
        let opened = ok(run(&mem, step, &mut seeded(50))?)?;
        let account = enrolled(&mem, &core, opened.token(), &self.browser, &device, T0)??;
        let live = login(&mem, &core, &self.browser, &mut device, &account, 4, T0)?;
        for (n, (key, bytes)) in (900..).zip(mem.core_contents(&Object::Passkeys)) {
            let effect = Effect::created(&mut seeded(n), key, bytes, None);
            self.rig.mem.with_core(&Object::Passkeys, |store| {
                ok(ok(store.apply(&effect, at(T0)))?)
            })?;
        }
        let object = Object::Account(account);
        let rows = mem.core_store(&object);
        self.rig.mem.core_objects.borrow_mut().push((object, rows));
        Ok((live, device))
    }
}
