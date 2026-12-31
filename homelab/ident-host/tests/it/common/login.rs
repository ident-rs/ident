use http::Response;
use http::StatusCode;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, SET_COOKIE};
use ident_accounts::{AccountId, BrowserToken, LoggedIn};
use ident_host::Object;
use ident_testkit::seeded;

use super::answer::lines;
use super::passkey::{Assertion, Authenticator, logged_in, run};
use super::setup::JSON;
use super::{Mem, Rig, T0, ok, same_objects};

pub(crate) struct Fixture {
    pub(crate) rig: Rig,
    pub(crate) browser: BrowserToken,
    pub(crate) device: Authenticator,
    pub(crate) account: AccountId,
}

impl Fixture {
    pub(crate) fn object(&self) -> Object {
        Object::Account(self.account.clone())
    }

    pub(crate) fn rows(&self) -> usize {
        self.rig.mem.core_contents(&Object::Passkeys).len()
    }
}

pub(crate) fn fixture() -> Result<Fixture, String> {
    let rig = Rig::new()?;
    let browser = BrowserToken::generate(&mut seeded(7));
    let mut device = Authenticator::new();
    let session = logged_in(&rig.mem, &rig.core, &rig.setup, &browser, &mut device, T0)?;
    rig.mem.forget();
    Ok(Fixture {
        rig,
        browser,
        device,
        account: session.context().account().clone(),
    })
}

pub(crate) fn logged(
    f: &Fixture,
    twin: &Mem,
    assertion: &Assertion,
    seed: u64,
) -> Result<LoggedIn, String> {
    ok(run(
        twin,
        f.rig
            .core
            .login_passkey(assertion.response()?, &f.browser, None, f.rig.mem.clock()),
        &mut seeded(seed),
    )?)
}

fn session_line(logged: &LoggedIn, life: u64) -> String {
    format!(
        "__Host-ident={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={life}",
        logged.token().display()
    )
}

pub(crate) fn welcomed(got: &Response<Vec<u8>>, logged: &LoggedIn, life: u64) {
    assert_eq!(got.status(), StatusCode::OK);
    assert_eq!(got.headers().len(), 3);
    assert_eq!(lines(got, CONTENT_TYPE), [JSON]);
    assert_eq!(lines(got, CACHE_CONTROL), ["no-store"]);
    assert_eq!(lines(got, SET_COOKIE), [session_line(logged, life)]);
    assert_eq!(got.body().as_slice(), b"{}");
}

pub(crate) fn rows_of_twin(f: &Fixture, twin: &Mem) {
    same_objects(&f.rig.mem, twin, &[Object::Passkeys, f.object()]);
}
