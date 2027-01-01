use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderValue, Request, Response};
use ident_accounts::{BROWSER_COOKIE, BrowserToken, Core};
use ident_base::Entropy;

use crate::authorize::lines;
use crate::jar::BROWSER_MAX_AGE;
use crate::posted::Posted;
use crate::problem::refused;
use crate::sessions::run;
use crate::{CookieName, ProblemType, SetCookie, Shell, cookie, layer};

pub const PASSKEY_START_PATH: &str = "/api/v1/login/passkey/start";

#[track_caller]
pub(crate) fn offered(written: Option<Vec<u8>>, fresh: Option<&BrowserToken>) -> Response<Vec<u8>> {
    let Some(body) = written else {
        return refused(ProblemType::Server);
    };
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    cookie::onto(response, fresh.map(minted), true)
}

pub(crate) fn minted(token: &BrowserToken) -> SetCookie {
    let value = format!("{}", token.display());
    SetCookie::set(CookieName::Browser, &value, BROWSER_MAX_AGE)
}

pub(crate) fn known(request: &Request<Vec<u8>>) -> Option<BrowserToken> {
    BrowserToken::parse(cookie::one(lines(request), BROWSER_COOKIE)?).ok()
}

pub(crate) fn browser(request: &Request<Vec<u8>>, e: &mut impl Entropy) -> (BrowserToken, bool) {
    match known(request) {
        Some(token) => (token, false),
        None => (BrowserToken::generate(e), true),
    }
}

pub(crate) async fn start<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    if !layer::empty(posted.body()) {
        return refused(ProblemType::Malformed);
    }
    let now = shell.now();
    let mut e = shell.entropy();
    let (browser, fresh) = browser(posted.request(), &mut e);
    match run(shell, core.passkey_start(&browser, now), now, &mut e).await {
        Ok(challenge) => offered(
            serde_json::to_vec(challenge.options()).ok(),
            fresh.then_some(&browser),
        ),
        Err(answer) => answer,
    }
}

#[cfg(test)]
mod tests {
    use http::header::{CACHE_CONTROL, CONTENT_TYPE, SET_COOKIE};
    use ident_accounts::BrowserToken;

    use super::offered;
    use crate::headers::lines;

    #[test]
    fn the_options_and_a_fresh_cookie_are_written_exactly() {
        let plain = offered(Some(b"x".to_vec()), None);
        assert_eq!(plain.status().as_u16(), 200);
        assert_eq!(plain.headers().len(), 2);
        assert_eq!(lines(&plain, CONTENT_TYPE), ["application/json"]);
        assert_eq!(lines(&plain, CACHE_CONTROL), ["no-store"]);
        assert_eq!(plain.body().as_slice(), b"x");
        let token = BrowserToken::generate(&mut ident_testkit::seeded(5));
        let given = offered(Some(b"x".to_vec()), Some(&token));
        assert_eq!(given.status().as_u16(), 200);
        assert_eq!(given.headers().len(), 3);
        assert_eq!(given.body().as_slice(), b"x");
        assert_eq!(
            lines(&given, SET_COOKIE),
            [format!(
                "__Host-ident-browser={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=34560000",
                token.display()
            )]
        );
        for fresh in [None, Some(&token)] {
            let refused = offered(None, fresh);
            assert_eq!(refused.status().as_u16(), 500);
            assert_eq!(refused.headers().len(), 2);
            assert!(refused.headers().get(SET_COOKIE).is_none());
            assert_eq!(
                refused.body().as_slice(),
                br#"{"type":"https://ident.rs/problem/server","title":"Server error","status":500}"#
            );
        }
    }
}
