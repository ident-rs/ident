use hmac::{Hmac, KeyInit as _, Mac as _};
use sha1::Sha1;

use super::enrol::{Jar, opened};
use super::hash::Mode;
use super::{Rig, ok};
use ident_accounts::{BROWSER_COOKIE, BrowserToken, LoggedIn, SESSION_COOKIE};

pub(crate) const LOGIN: &str = "/api/v1/login/pair";
pub(crate) const STEP_UP: &str = "/api/v1/step-up/pair";
pub(crate) const START: &str = "/api/v1/enrol/pair/start";
pub(crate) const FINISH: &str = "/api/v1/enrol/pair/finish";
pub(crate) const PASSWORD: &str = "correct horse battery staple";
const OTHER: &str = "0018A45C4D1DEF81644B54AB7F969B88D65:4";

pub(crate) struct App {
    pub(crate) uri: String,
    pub(crate) text: String,
    key: Vec<u8>,
}

impl App {
    pub(crate) fn scan(body: &[u8]) -> Result<Self, String> {
        Self::scan_of("ada", body)
    }

    fn scan_of(who: &str, body: &[u8]) -> Result<Self, String> {
        let body = ok(std::str::from_utf8(body))?;
        let rest = body
            .strip_prefix(&format!(r#"{{"uri":"otpauth://totp/Example:{who}?secret="#))
            .ok_or_else(|| format!("no offer: {body}"))?;
        let text = rest
            .strip_suffix(r#"&issuer=Example&algorithm=SHA1&digits=6&period=30"}"#)
            .ok_or_else(|| format!("no offer: {body}"))?;
        let (mut bits, mut held, mut key) = (0_u32, 0_u32, Vec::new());
        for letter in text.chars() {
            let value = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
                .find(letter)
                .ok_or("no base32")?;
            bits = (bits << 5 | ok(u32::try_from(value))?) & 0xfff;
            held += 5;
            if held >= 8 {
                held -= 8;
                key.push(ok(u8::try_from(bits >> held & 0xff))?);
            }
        }
        assert_eq!(key.len(), 20);
        let uri = body
            .strip_prefix(r#"{"uri":""#)
            .and_then(|rest| rest.strip_suffix(r#""}"#))
            .ok_or("no address")?
            .to_owned();
        let text = text.to_owned();
        Ok(Self { uri, text, key })
    }

    pub(crate) fn code(&self, now: u64) -> Result<String, String> {
        let mut mac = ok(Hmac::<Sha1>::new_from_slice(&self.key))?;
        mac.update(&(now / 30).to_be_bytes());
        let mac = mac.finalize().into_bytes();
        let at = usize::from(mac.last().ok_or("no tag")? & 0x0f);
        let four = mac.get(at..).and_then(|rest| rest.first_chunk());
        let four = *four.ok_or("no four bytes")?;
        let number = u32::from_be_bytes(four) & 0x7fff_ffff;
        Ok(format!("{:06}", number % 1_000_000))
    }

    pub(crate) fn wrong(&self, now: u64) -> Result<String, String> {
        let near = [self.code(now - 30)?, self.code(now)?, self.code(now + 30)?];
        let mut texts = ["000000", "111111", "222222", "333333"].into_iter();
        let text = texts.find(|text| near.iter().all(|code| code != text));
        Ok(text.ok_or("four codes of three steps")?.to_owned())
    }
}

pub(crate) fn form(who: &str, password: &str, code: &str) -> String {
    format!(r#"{{"identifier":"{who}","password":"{password}","code":"{code}"}}"#)
}

pub(crate) fn chosen(password: &str) -> String {
    format!(r#"{{"password":"{password}"}}"#)
}

pub(crate) fn code_of(code: &str) -> String {
    format!(r#"{{"code":"{code}"}}"#)
}

pub(crate) fn ready(seed: u64) -> Result<(Rig, Jar), String> {
    let (rig, jar) = opened(seed)?;
    hashing(&rig);
    Ok((rig, jar))
}

pub(crate) fn hashing(rig: &Rig) {
    rig.mem.hasher.mode.set(Mode::Computes);
    *rig.mem.corpus.borrow_mut() = Ok(OTHER.as_bytes().to_vec());
}

pub(crate) fn enrolled(rig: &Rig, jar: &mut Jar, seed: u64) -> Result<App, String> {
    enrolled_of("ada", rig, jar, seed)
}

pub(crate) fn enrolled_of(who: &str, rig: &Rig, jar: &mut Jar, seed: u64) -> Result<App, String> {
    hashing(rig);
    let got = jar.send(rig, START, &chosen(PASSWORD), seed)?;
    let app = App::scan_of(who, got.body())?;
    let code = app.code(rig.mem.now.get())?;
    let got = jar.send(rig, FINISH, &code_of(&code), seed + 1)?;
    assert_eq!(got.status().as_u16(), 200);
    Ok(app)
}

/// The person of `live`, in the same browser, signed in again with a new password and its code.
pub(crate) fn by_password(
    rig: &Rig,
    live: &LoggedIn,
    browser: &BrowserToken,
    seed: u64,
) -> Result<Jar, String> {
    let mut jar = Jar::default();
    jar.set(BROWSER_COOKIE, &browser.display().to_string());
    jar.set(SESSION_COOKIE, &live.token().display().to_string());
    let opened = jar.send(rig, "/api/v1/enrol", "{}", seed)?;
    assert_eq!(opened.status().as_u16(), 200);
    let app = enrolled(rig, &mut jar, seed + 1)?;
    let now = rig.mem.now.get() + 30;
    rig.mem.now.set(now);
    let form = form("ada", PASSWORD, &app.code(now)?);
    let entered = jar.send(rig, LOGIN, &form, seed + 3)?;
    assert_eq!(entered.status().as_u16(), 200);
    Ok(jar)
}

pub(crate) fn paired(seed: u64) -> Result<(Rig, Jar, App), String> {
    let (rig, mut jar) = opened(seed)?;
    let app = enrolled(&rig, &mut jar, seed + 1)?;
    rig.mem.forget();
    rig.mem.hasher.asked.take();
    Ok((rig, jar, app))
}
