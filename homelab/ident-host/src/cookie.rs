use core::fmt;

use http::header::SET_COOKIE;
use http::{HeaderValue, Response};
use ident_accounts::{BROWSER_COOKIE, ENROL_COOKIE, SESSION_COOKIE};

use crate::authorize::unavailable;
use crate::jar;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CookieName {
    Session,
    Browser,
    Enrol,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SameSite {
    Lax,
    Strict,
}

impl CookieName {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Session => SESSION_COOKIE,
            Self::Browser => BROWSER_COOKIE,
            Self::Enrol => ENROL_COOKIE,
        }
    }

    pub const fn same_site(self) -> SameSite {
        jar::same_site(self)
    }
}

pub struct SetCookie {
    name: CookieName,
    line: String,
}

impl SetCookie {
    /// Cleared where `value` is no token.
    pub fn set(name: CookieName, value: &str, max_age: u64) -> Self {
        let kept = jar::keep(value.as_bytes(), max_age);
        let value = if kept.valued { value } else { "" };
        let same_site = match name.same_site() {
            SameSite::Lax => "Lax",
            SameSite::Strict => "Strict",
        };
        let line = format!(
            "{}={}; Path=/; Secure; HttpOnly; SameSite={}; Max-Age={}",
            name.name(),
            value,
            same_site,
            kept.max_age
        );
        Self { name, line }
    }

    pub fn clear(name: CookieName) -> Self {
        Self::set(name, "", 0)
    }

    pub fn header(&self) -> &str {
        &self.line
    }
}

impl fmt::Debug for SetCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SetCookie").field(&self.name).finish()
    }
}

pub(crate) fn onto(
    mut response: Response<Vec<u8>>,
    cookies: impl IntoIterator<Item = SetCookie>,
    replace: bool,
) -> Response<Vec<u8>> {
    for (nth, cookie) in cookies.into_iter().enumerate() {
        let Ok(line) = HeaderValue::try_from(cookie.header()) else {
            return unavailable();
        };
        if replace && nth == 0 {
            response.headers_mut().insert(SET_COOKIE, line);
        } else {
            response.headers_mut().append(SET_COOKIE, line);
        }
    }
    response
}

pub(crate) fn one<'a>(lines: impl Iterator<Item = &'a [u8]>, name: &str) -> Option<&'a str> {
    let mut found = None;
    for line in lines {
        let text = core::str::from_utf8(line).ok()?;
        for pair in text.split(';') {
            let pair = pair.trim_matches([' ', '\t']);
            if let Some((key, value)) = pair.split_once('=')
                && key == name
            {
                if found.is_some() {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use http::header::{CACHE_CONTROL, SET_COOKIE};
    use http::{HeaderValue, Response};

    use super::{CookieName, SetCookie, onto};
    use crate::headers::lines;

    const SESSION: &str = "__Host-ident=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0";
    const ENROL: &str = "__Host-ident-enrol=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0";

    fn answer() -> Response<Vec<u8>> {
        let mut response = Response::new(b"body".to_vec());
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.append(SET_COOKIE, HeaderValue::from_static("a=b"));
        headers.append(SET_COOKIE, HeaderValue::from_static("c=d"));
        response
    }

    fn two() -> [SetCookie; 2] {
        [
            SetCookie::clear(CookieName::Session),
            SetCookie::clear(CookieName::Enrol),
        ]
    }

    #[test]
    fn cookies_replace_the_lines_of_an_answer_or_follow_them() {
        let replaced = onto(answer(), two(), true);
        assert_eq!(lines(&replaced, SET_COOKIE), [SESSION, ENROL]);
        let followed = onto(answer(), two(), false);
        assert_eq!(lines(&followed, SET_COOKIE), ["a=b", "c=d", SESSION, ENROL]);
        for got in [replaced, followed] {
            assert_eq!(lines(&got, CACHE_CONTROL), ["no-store"]);
            assert_eq!(got.status().as_u16(), 200);
            assert_eq!(got.body().as_slice(), b"body");
        }
    }
}
